import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ReachQuery } from "./ReachQuery";
import { SAVED_QUERIES_KEY } from "../lib/savedQueries";
import {
  button,
  change,
  cleanup,
  click,
  flush,
  jsonResponse,
  render,
  sample,
  submit,
  useFakeApi,
  useOffline,
} from "../test/dom";

beforeEach(() => {
  localStorage.clear();
  useOffline();
});
afterEach(cleanup);

describe("ReachQuery offline", () => {
  it("answers who can reach admin in the browser", async () => {
    const { container } = render(<ReachQuery report={sample} />);
    expect(container.textContent).toContain("Computed in the browser");
    change(container.querySelector('input[list="reach-subjects"]'), "admin");
    submit(container.querySelector("form"));
    await flush();
    const rows = container.querySelectorAll('table[aria-label="Reach results"] tbody tr');
    expect(rows).toHaveLength(4);
    expect(container.textContent).toContain("4 principals can reach admin");
  });

  it("switches direction and flags admin-equivalent reach", async () => {
    const { container } = render(<ReachQuery report={sample} />);
    click(button(container, "what can"));
    change(container.querySelector('input[list="reach-subjects"]'), "alice");
    submit(container.querySelector("form"));
    await flush();
    expect(container.textContent).toContain("alice can reach 4 nodes");
    expect(container.textContent).toContain("admin-equivalent");
  });

  it("shows an error for an unknown node", async () => {
    const { container } = render(<ReachQuery report={sample} />);
    change(container.querySelector('input[list="reach-subjects"]'), "nobody");
    submit(container.querySelector("form"));
    await flush();
    expect(container.querySelector('[role="alert"]')?.textContent).toContain("no node named nobody");
  });

  it("saves, reruns and deletes a query", async () => {
    const { container } = render(<ReachQuery report={sample} />);
    change(container.querySelector('input[list="reach-subjects"]'), "admin");
    click(button(container, "Save query"));
    expect(JSON.parse(localStorage.getItem(SAVED_QUERIES_KEY)!)).toHaveLength(1);
    expect(button(container, "Saved").disabled).toBe(true);
    change(container.querySelector('input[list="reach-subjects"]'), "");
    click(button(container, "who can reach admin"));
    await flush();
    expect(container.querySelectorAll('table[aria-label="Reach results"] tbody tr')).toHaveLength(4);
    click(container.querySelector('[aria-label="Delete saved query who can reach admin"]'));
    expect(container.querySelector('[aria-label="Saved queries"]')).toBeNull();
    expect(JSON.parse(localStorage.getItem(SAVED_QUERIES_KEY)!)).toEqual([]);
  });
});

describe("ReachQuery with the API", () => {
  it("asks the server", async () => {
    useFakeApi();
    const fetchMock = vi.fn().mockResolvedValue(
      jsonResponse({
        direction: "what-can",
        subject: "arn:aws:iam::111122223333:user/alice",
        subject_label: "alice",
        admin: false,
        count: 1,
        hits: [
          {
            node_id: "arn:aws:iam::111122223333:role/ci-deployer",
            label: "ci-deployer",
            kind: "identity",
            admin: false,
            sensitivity: "none",
            hops: 1,
            conditional: false,
            via: [],
          },
        ],
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const { container } = render(<ReachQuery report={sample} />);
    expect(container.textContent).toContain("Answered by the API");
    click(button(container, "what can"));
    change(container.querySelector('input[list="reach-subjects"]'), "alice");
    submit(container.querySelector("form"));
    await flush();
    expect(fetchMock.mock.calls[0][0]).toBe(
      "http://api.test/environments/starter-org/query/reach?source=alice",
    );
    expect(container.textContent).toContain("alice can reach 1 node");
    // the server's "none" sensitivity is not shown as a badge
    expect(container.querySelector('table[aria-label="Reach results"] .sev')).toBeNull();
    vi.unstubAllGlobals();
  });
});
