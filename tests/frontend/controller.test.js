// @vitest-environment jsdom

import fs from "node:fs/promises";

import { beforeEach, expect, test, vi } from "vitest";

import { bootstrap } from "../../mail_manager/static/js/app.js";


class FakeApi extends EventTarget {
  constructor() {
    super();
    this.setCsrfToken = vi.fn();
    this.clearCsrfToken = vi.fn();
    this.get = vi.fn(async (path) => {
      if (path === "/api/check-auth") {
        return { authenticated: true, csrfToken: "csrf-value" };
      }
      if (path === "/api/accounts") {
        return [{ id: 7, email: "user@example.com", bound: false, tokenValid: true }];
      }
      throw new Error(`unexpected GET ${path}`);
    });
    this.post = vi.fn(async (path) => {
      if (path === "/api/accounts/7/mail") {
        return [];
      }
      if (path === "/api/accounts/7/verify-code") {
        return { code: "482913" };
      }
      if (path === "/api/accounts/7/reveal") {
        return {
          email: "user@example.com",
          password: "mail-secret",
          clientId: "client-id",
          refreshToken: "refresh-secret",
        };
      }
      if (path === "/api/accounts/check-bound") {
        return [{ id: 7, bound: false }];
      }
      if (path === "/api/accounts/random-unbound") {
        return { id: 7, email: "user@example.com" };
      }
      throw new Error(`unexpected POST ${path}`);
    });
    this.patch = vi.fn();
    this.delete = vi.fn();
  }
}


async function loadPage(api = new FakeApi()) {
  const html = await fs.readFile("mail_manager/static/index.html", "utf8");
  const parsed = new DOMParser().parseFromString(html, "text/html");
  document.head.replaceChildren(...parsed.head.childNodes);
  document.body.replaceChildren(...parsed.body.childNodes);
  document.body.setAttribute("data-app-root", "");
  bootstrap(document, api);
  await vi.waitFor(() => {
    expect(document.querySelector(".account-email")?.textContent).toBe("user@example.com");
  });
  return api;
}


beforeEach(() => {
  vi.useRealTimers();
  document.head.replaceChildren();
  document.body.replaceChildren();
});


test("mailbox controls use the exact account-id API contracts", async () => {
  const api = await loadPage();

  document.querySelector('[data-action="mail"]').click();
  await vi.waitFor(() => {
    expect(api.post).toHaveBeenCalledWith("/api/accounts/7/mail", {
      folder: "inbox",
      limit: 100,
    });
  });

  document.querySelector('[data-folder="junkemail"]').click();
  await vi.waitFor(() => {
    expect(api.post).toHaveBeenCalledWith("/api/accounts/7/mail", {
      folder: "junkemail",
      limit: 100,
    });
  });

  document.querySelector("#mail-keyword").value = "OpenAI";
  document.querySelector("#verify-code").click();
  await vi.waitFor(() => {
    expect(api.post).toHaveBeenCalledWith("/api/accounts/7/verify-code", {
      keyword: "OpenAI",
      maxResults: 100,
    });
  });
});


test("bound check and random lookup submit only account metadata", async () => {
  const api = await loadPage();
  const checkbox = document.querySelector(".account-select");
  checkbox.checked = true;
  checkbox.dispatchEvent(new Event("change", { bubbles: true }));

  document.querySelector("#check-bound").click();
  document.querySelector("#random-unbound").click();

  await vi.waitFor(() => {
    expect(api.post).toHaveBeenCalledWith("/api/accounts/check-bound", { ids: [7] });
    expect(api.post).toHaveBeenCalledWith("/api/accounts/random-unbound", {});
  });
});


test("revealed credential text is erased after sixty seconds", async () => {
  const api = await loadPage();
  vi.useFakeTimers();

  document.querySelector('[data-action="reveal"]').click();
  await vi.advanceTimersByTimeAsync(0);
  expect(document.querySelector("#secret-password").textContent).toBe("mail-secret");

  await vi.advanceTimersByTimeAsync(60_000);
  expect(document.querySelector("#secret-password").textContent).toBe("");
  expect(document.querySelector("#secret-refreshToken").textContent).toBe("");
});


test("a stale mailbox response cannot replace the newly selected folder", async () => {
  const api = await loadPage();
  let resolveInbox;
  let resolveJunk;
  api.post.mockImplementation((_path, body) => new Promise((resolve) => {
    if (body.folder === "inbox") {
      resolveInbox = resolve;
    } else {
      resolveJunk = resolve;
    }
  }));

  document.querySelector('[data-action="mail"]').click();
  await vi.waitFor(() => expect(resolveInbox).toBeTypeOf("function"));
  document.querySelector('[data-folder="junkemail"]').click();
  await vi.waitFor(() => expect(resolveJunk).toBeTypeOf("function"));

  resolveJunk([{ id: "junk", subject: "Junk result", sender: "j@example.com", date: "now" }]);
  await vi.waitFor(() => expect(document.querySelector(".mail-subject")?.textContent).toBe("Junk result"));
  resolveInbox([{ id: "inbox", subject: "Stale inbox", sender: "i@example.com", date: "before" }]);
  await Promise.resolve();
  await Promise.resolve();

  expect(document.querySelector(".mail-subject")?.textContent).toBe("Junk result");
});
