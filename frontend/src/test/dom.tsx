import { act } from "react";
import type { ReactElement } from "react";
import { createRoot } from "react-dom/client";
import type { Report } from "../types";
import sampleJson from "../../public/sample.json";
import usageJson from "../../public/usage.json";
import federatedJson from "../../public/federated.json";

// Minimal DOM helpers for component tests: react-dom's own root and act, so the
// tests need no extra testing library.

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

export const sample = sampleJson as unknown as Report;
export const usageSample = usageJson as unknown as Report;
export const federatedSample = federatedJson as unknown as Report;

export interface Mounted {
  container: HTMLDivElement;
  unmount: () => void;
}

const mounted: Mounted[] = [];

export function render(ui: ReactElement): Mounted {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  act(() => root.render(ui));
  const handle = {
    container,
    unmount: () => {
      act(() => root.unmount());
      container.remove();
    },
  };
  mounted.push(handle);
  return handle;
}

export function cleanup(): void {
  while (mounted.length) mounted.pop()!.unmount();
}

/** Let pending promises (mocked fetches) settle and React re-render. */
export async function flush(): Promise<void> {
  for (let i = 0; i < 3; i++) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, 0));
    });
  }
}

export function click(el: Element | null | undefined): void {
  if (!el) throw new Error("element to click not found");
  act(() => {
    el.dispatchEvent(new MouseEvent("click", { bubbles: true }));
  });
}

/** Set a controlled input or select's value the way React expects. */
export function change(el: Element | null | undefined, value: string): void {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLSelectElement)) {
    throw new Error("input to change not found");
  }
  const proto = Object.getPrototypeOf(el) as object;
  const setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
  act(() => {
    setter?.call(el, value);
    el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true }));
  });
}

export function submit(form: Element | null | undefined): void {
  if (!(form instanceof HTMLFormElement)) throw new Error("form not found");
  act(() => {
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
  });
}

/** The first button whose text contains `text`. */
export function button(root: ParentNode, text: string): HTMLButtonElement {
  const found = [...root.querySelectorAll("button")].find((b) => b.textContent?.includes(text));
  if (!found) throw new Error(`no button with text ${text}`);
  return found;
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

/** Point the console at a fake API, so api.ts takes its live paths. */
export function useFakeApi(): void {
  window.history.replaceState(null, "", "/?api=http://api.test");
}

export function useOffline(): void {
  window.history.replaceState(null, "", "/");
}
