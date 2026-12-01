import { afterEach, describe, expect, it } from "vitest";
import { applyDocumentLocale } from "../index";

const hadDocument = typeof globalThis.document !== "undefined";
const savedDocument = globalThis.document;

function installDocumentStub() {
  Object.defineProperty(globalThis, "document", {
    value: { documentElement: {} },
    configurable: true,
  });
}

afterEach(() => {
  if (hadDocument) {
    Object.defineProperty(globalThis, "document", {
      value: savedDocument,
      configurable: true,
    });
  } else {
    delete (globalThis as { document?: unknown }).document;
  }
});

describe("applyDocumentLocale", () => {
  it("sets lang and LTR direction for a non-Arabic locale", () => {
    installDocumentStub();
    applyDocumentLocale("ru");
    expect(globalThis.document.documentElement.lang).toBe("ru");
    expect(globalThis.document.documentElement.dir).toBe("ltr");
    applyDocumentLocale("en");
    expect(globalThis.document.documentElement.lang).toBe("en");
    expect(globalThis.document.documentElement.dir).toBe("ltr");
  });

  it("switches the document to RTL for Arabic", () => {
    installDocumentStub();
    applyDocumentLocale("ar");
    expect(globalThis.document.documentElement.lang).toBe("ar");
    expect(globalThis.document.documentElement.dir).toBe("rtl");
  });

  it("is a no-op outside a DOM runtime", () => {
    if (hadDocument) return;
    expect(() => applyDocumentLocale("ar")).not.toThrow();
  });
});
