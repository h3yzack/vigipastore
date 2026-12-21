import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";
import { inspectOrFill } from "../chrome/fill.js";

const { JSDOM } = createRequire(
  new URL("../../package.json", import.meta.url),
)("jsdom");
const url = "https://accounts.example.test/sign-in";
const loginForm = `<form method="post" action="/session">
  <input type="email" name="email" autocomplete="username">
  <input type="password" name="password" autocomplete="current-password">
  <button type="submit">Sign in</button>
</form>`;

function fixture(markup = loginForm, address = url) {
  const dom = new JSDOM(markup, {
    url: address,
    runScripts: "outside-only",
    beforeParse(window) {
      window.HTMLElement.prototype.getBoundingClientRect = () => ({
        width: 100,
        height: 30,
      });
      window.HTMLElement.prototype.checkVisibility = function () {
        return !this.hidden;
      };
    },
  });
  return {
    dom,
    inspect: () =>
      dom.window.eval(
        `(${inspectOrFill.toString()})("inspect", ${JSON.stringify(address)})`,
      ),
    fill: () =>
      dom.window.eval(
        `(${inspectOrFill.toString()})("fill", ${JSON.stringify(address)}, "sample@example.test", "sample-password")`,
      ),
    values: () =>
      [...dom.window.document.querySelectorAll("input")].map(
        (input) => input.value,
      ),
  };
}

test("fills the selected sign-in form once without submitting it", () => {
  const page = fixture();
  let submitted = false;
  page.dom.window.document
    .querySelector("form")
    .addEventListener("submit", () => {
      submitted = true;
    });
  assert.equal(page.inspect(), true);
  assert.deepEqual(page.values(), ["", ""]);
  assert.equal(page.fill(), true);
  assert.deepEqual(page.values(), ["sample@example.test", "sample-password"]);
  assert.equal(submitted, false);
  assert.equal(page.fill(), false);
});

test("rejects uncertain, insecure or redirected forms", () => {
  for (const markup of [
    loginForm.replace(
      'action="/session"',
      'action="https://other.example.test/session"',
    ),
    loginForm.replace('method="post"', 'method="get"'),
    loginForm.replace(
      'type="submit"',
      'type="submit" formaction="https://other.example.test/session"',
    ),
    loginForm.replace(
      'type="submit"',
      'type="submit" formtarget="other-frame"',
    ),
    loginForm.replace("current-password", "new-password"),
    loginForm.replace('type="password"', 'hidden type="password"'),
    loginForm + loginForm,
  ])
    assert.equal(fixture(markup).inspect(), false);
  assert.equal(
    fixture(loginForm, "http://accounts.example.test/login").inspect(),
    false,
  );

  const parent = fixture("<iframe></iframe>");
  const frame =
    parent.dom.window.document.querySelector("iframe").contentWindow;
  frame.document.body.innerHTML = loginForm;
  assert.equal(
    frame.eval(`(${inspectOrFill.toString()})("inspect", "about:blank")`),
    false,
  );
});

test("refuses to fill replaced fields or a changed form destination", () => {
  for (const mutate of [
    (document) => {
      document.querySelector("form").outerHTML = loginForm;
    },
    (document) => {
      document.querySelector("form").action = "/different";
    },
  ]) {
    const page = fixture();
    assert.equal(page.inspect(), true);
    mutate(page.dom.window.document);
    assert.equal(page.fill(), false);
    assert.deepEqual(page.values(), ["", ""]);
  }
});
