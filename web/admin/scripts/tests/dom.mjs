import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { setImmediate } from "node:timers/promises";

const require = createRequire(import.meta.url);
export const { h, render } = require("preact");
export const { act } = require("preact/test-utils");

export function globals(context, properties) {
  for (const [name, value] of Object.entries(properties)) {
    const original = Object.getOwnPropertyDescriptor(globalThis, name);
    Object.defineProperty(globalThis, name, { configurable: true, writable: true, value });
    context.after(() => {
      if (original) Object.defineProperty(globalThis, name, original);
      else delete globalThis[name];
    });
  }
}

// Implement the subset of the DOM used by Preact's diff and these controls.
class Element {
  childNodes = [];
  attributes = new Map();
  listeners = new Map();
  style = {
    setProperty(name, value) { this[name] = value; },
    removeProperty(name) { delete this[name]; },
  };
  value = "";
  disabled = false;
  clientHeight = 200;
  offsetHeight = 64;
  parentNode = null;

  constructor(name, data) {
    this.localName = name;
    this.nodeType = data === undefined ? 1 : 3;
    this.data = data;
  }

  get parentElement() { return this.parentNode; }
  get firstChild() { return this.childNodes[0] ?? null; }
  get nextSibling() {
    const siblings = this.parentNode?.childNodes;
    return siblings?.[siblings.indexOf(this) + 1] ?? null;
  }
  get textContent() {
    return this.nodeType === 3 ? this.data : this.childNodes.map((child) => child.textContent).join("");
  }
  set textContent(value) {
    this.childNodes = [];
    this.append(value);
  }
  get className() { return this.getAttribute("class") ?? ""; }
  set className(value) { this.setAttribute("class", value); }
  get id() { return this.getAttribute("id"); }
  set id(value) { this.setAttribute("id", value); }
  setAttribute(key, value) { this.attributes.set(key, String(value)); }
  getAttribute(key) { return this.attributes.get(key) ?? null; }
  removeAttribute(key) { this.attributes.delete(key); }

  append(...items) {
    for (const item of items) this.insertBefore(typeof item === "string" ? document.createTextNode(item) : item);
  }
  insertBefore(child, next) {
    child.remove();
    const index = next ? this.childNodes.indexOf(next) : this.childNodes.length;
    this.childNodes.splice(index, 0, child);
    child.parentNode = this;
  }
  remove() {
    if (this.parentNode) this.parentNode.removeChild(this);
  }
  removeChild(child) {
    this.childNodes.splice(this.childNodes.indexOf(child), 1);
    child.parentNode = null;
  }
  contains(child) { return child === this || !!child?.parentNode && this.contains(child.parentNode); }

  matches(selector) {
    if (this.nodeType !== 1) return false;
    if (selector === ":focus-visible") return document.activeElement === this;
    if (selector.endsWith(":invalid")) return false;
    if (selector.endsWith(":enabled")) return !this.disabled && this.matches(selector.slice(0, -8));
    if (selector.startsWith(".")) return this.className.split(" ").includes(selector.slice(1));
    if (selector.startsWith("#")) return this.id === selector.slice(1);
    const attribute = /^(\w*)\[([\w-]+)="?([^"\]]+)"?\]$/.exec(selector);
    if (attribute) {
      const [, tag, name, value] = attribute;
      return (!tag || this.localName === tag) && this.getAttribute(name) === value;
    }
    return this.localName === selector;
  }
  closest(selector) {
    return this.matches(selector) ? this : this.parentNode?.closest(selector) ?? null;
  }
  querySelectorAll(selector) {
    const choices = selector.split(/,\s*(?=[a-z]+[:\[])/);
    return this.childNodes.flatMap((child) => [
      ...(choices.some((choice) => child.matches(choice)) ? [child] : []),
      ...child.querySelectorAll(selector),
    ]);
  }
  querySelector(selector) {
    return selector.includes(",")
      ? this.querySelectorAll(selector)[0] ?? null
      : selector.split(" ").reduce((node, part) => node?.querySelectorAll(part)[0], this) ?? null;
  }
  find(selector) {
    const found = this.querySelector(selector);
    assert.ok(found, "Missing element " + selector);
    return found;
  }
  button(label) {
    const found = this.querySelectorAll("button").find((button) =>
      button.textContent === label || button.getAttribute("aria-label") === label);
    assert.ok(found, "Missing button " + label);
    return found;
  }

  addEventListener(name, handler) {
    if (!this.listeners.has(name)) this.listeners.set(name, new Set());
    this.listeners.get(name).add(handler);
  }
  removeEventListener(name, handler) { this.listeners.get(name)?.delete(handler); }
  emit(type, props = {}) {
    const event = {
      type, target: this,
      preventDefault() { this.defaultPrevented = true; },
      ...props,
    };
    for (let node = this; node; node = node.parentNode) {
      event.currentTarget = node;
      for (const handler of node.listeners.get(type) ?? []) handler.call(node, event);
      node["on" + type]?.(event);
    }
    return event;
  }
  click() { if (!this.disabled) this.emit("click"); }
  focus(options) {
    if (this.disabled) return;
    this.focusOptions = options;
    document.activeElement = this;
    this.emit("focusin");
  }
  input(value) {
    this.value = value;
    this.valueAsNumber = Number(value);
    this.emit("input");
  }
  getBoundingClientRect() { return { top: 10, left: 5, width: 300, height: 50, bottom: 60 }; }
  scrollIntoView(options) { this.scrolled = options; }
  scrollTo(options) { this.scroll = options; }
  setSelectionRange(start, end) { this.selection = [start, end]; }
}

for (const event of ["click", "input", "change", "keydown", "focus", "blur", "focusin", "focusout", "pointerenter", "pointerleave"]) {
  Element.prototype["on" + event] = null;
}

export function installDom(context) {
  const document = Object.assign(new Element("document"), {
    createElement: (name) => new Element(name),
    createElementNS: (namespace, name) => new Element(name),
    createTextNode: (value) => new Element("#text", String(value)),
    getElementById: (name) => document.querySelector("#" + name),
  });
  const window = Object.assign(new Element("window"), { matchMedia: () => ({ matches: false }) });
  globals(context, {
    document, window,
    requestAnimationFrame: (handler) => queueMicrotask(handler),
    getComputedStyle: () => ({ lineHeight: "20px" }),
    ResizeObserver: class {
      constructor(callback) { this.callback = callback; }
      observe() { this.callback(); }
      disconnect() {}
    },
  });
  return document;
}

export const flush = () => act(() => setImmediate());

export function mount(context, Component, properties) {
  const root = new Element("div");
  context.after(() => act(() => { render(null, root); }));
  installDom(context).append(root);
  const update = (props) => act(() => { render(h(Component, props), root); });
  update(properties);
  return Object.assign(root, { update });
}
