// This function runs in Chrome's isolated world in the selected top-level document.
export function inspectOrFill(mode, expectedUrl, login, password) {
  if (
    window.top !== window ||
    location.protocol !== "https:" ||
    location.href !== expectedUrl
  )
    return false;

  function visible(input) {
    const rect = input.getBoundingClientRect();
    const style = getComputedStyle(input);
    return (
      input.isConnected &&
      rect.width > 0 &&
      rect.height > 0 &&
      (input.checkVisibility?.({
        checkOpacity: true,
        checkVisibilityCSS: true,
      }) ??
        true) &&
      style.visibility === "visible" &&
      !input.matches(":disabled, [readonly]")
    );
  }

  function localDestination(action, method, target) {
    try {
      const url = new URL(action || location.href, document.baseURI);
      return (
        url.origin === location.origin &&
        !url.username &&
        !url.password &&
        method.toLowerCase() === "post" &&
        (target === "" || target.toLowerCase() === "_self")
      );
    } catch {
      return false;
    }
  }

  const passwords = [
    ...document.querySelectorAll("input[type=password]"),
  ].filter(visible);
  if (passwords.length !== 1) return false;
  const secret = passwords[0];
  const form = secret.form;
  const baseTarget =
    document.querySelector("base[target]")?.getAttribute("target") ?? "";
  const formTarget = form?.target || baseTarget;
  if (
    !form ||
    !secret.name ||
    !form.contains(secret) ||
    secret.autocomplete.split(/\s+/).includes("new-password") ||
    !localDestination(form.action, form.method, formTarget)
  )
    return false;

  // A submit button may override the form's destination, method, or target.
  for (const element of document.querySelectorAll(
    "button, input[type=submit], input[type=image]",
  )) {
    if (
      element.form !== form ||
      (element.type !== "submit" && element.type !== "image")
    )
      continue;
    if (
      !localDestination(
        element.getAttribute("formaction") ?? form.action,
        element.getAttribute("formmethod") ?? form.method,
        element.getAttribute("formtarget") || formTarget,
      )
    )
      return false;
  }

  const candidates = [...form.querySelectorAll("input")].filter(
    (input) =>
      input.form === form &&
      input.name &&
      ["text", "email", "tel"].includes(input.type) &&
      visible(input),
  );
  const named = candidates.filter((input) =>
    input.autocomplete.split(/\s+/).includes("username"),
  );
  const choices =
    named.length > 0
      ? named
      : candidates.filter(
          (input) =>
            input.type === "email" ||
            /^(user(name)?|login|email|identifier)$/i.test(input.name),
        );
  if (choices.length !== 1) return false;
  const username = choices[0];
  if (mode === "inspect") {
    globalThis.vigipastoreCandidate = {
      form,
      username,
      secret,
      url: expectedUrl,
      action: form.action,
    };
    return true;
  }
  const previous = globalThis.vigipastoreCandidate;
  delete globalThis.vigipastoreCandidate;
  if (
    !previous ||
    previous.form !== form ||
    previous.username !== username ||
    previous.secret !== secret ||
    previous.url !== expectedUrl ||
    previous.action !== form.action ||
    typeof login !== "string" ||
    typeof password !== "string" ||
    (username.maxLength >= 0 && login.length > username.maxLength) ||
    (secret.maxLength >= 0 && password.length > secret.maxLength)
  )
    return false;

  const setValue = Object.getOwnPropertyDescriptor(
    HTMLInputElement.prototype,
    "value",
  ).set;
  const oldLogin = username.value;
  const oldPassword = secret.value;
  setValue.call(username, login);
  setValue.call(secret, password);
  if (username.value !== login || secret.value !== password) {
    setValue.call(username, oldLogin);
    setValue.call(secret, oldPassword);
    return false;
  }
  for (const input of [username, secret]) {
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  }
  return true;
}
