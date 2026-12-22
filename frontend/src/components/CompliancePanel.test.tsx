import { afterEach, describe, expect, it, vi } from "vitest";
import { CompliancePanel } from "./CompliancePanel";
import { button, cleanup, click, render, sample } from "../test/dom";

afterEach(cleanup);

describe("CompliancePanel", () => {
  it("lists the first framework's controls with the notice and source", () => {
    const { container } = render(<CompliancePanel report={sample} onOpenFinding={() => {}} />);
    const cis = sample.compliance![0];
    expect(container.querySelector("h2")?.textContent).toBe("Compliance Mapping");
    const rows = container.querySelectorAll('table[aria-label="cis-aws-3.0 controls"] tbody tr');
    expect(rows).toHaveLength(cis.results.length);
    expect(container.querySelector('[role="note"]')?.textContent).toContain("not that the control is met");
    expect(container.querySelector(`a[href="${cis.source}"]`)?.getAttribute("rel")).toContain("noopener");
  });

  it("switches framework and filters to controls with findings", () => {
    const { container } = render(<CompliancePanel report={sample} onOpenFinding={() => {}} />);
    click(button(container, "nist-800-53-r5"));
    const nist = sample.compliance!.find((f) => f.framework === "nist-800-53-r5")!;
    const table = () => container.querySelector('table[aria-label="nist-800-53-r5 controls"]');
    expect(table()?.querySelectorAll("tbody tr")).toHaveLength(nist.results.length);
    const box = container.querySelector('input[type="checkbox"]') as HTMLInputElement;
    click(box);
    expect(table()?.querySelectorAll("tbody tr")).toHaveLength(
      nist.results.filter((c) => c.status === "findings").length,
    );
    expect(box.checked).toBe(true);
  });

  it("opens a related finding", () => {
    const open = vi.fn();
    const { container } = render(<CompliancePanel report={sample} onOpenFinding={open} />);
    const control = sample.compliance![0].results.find((c) => c.finding_ids.length > 0)!;
    click(container.querySelector(`tr[aria-label^="${control.id} "]`));
    expect(container.querySelector(".panel-title")?.textContent).toContain(control.id);
    const first = container.querySelector(".related-finding");
    click(first);
    const expected = sample.findings.findIndex((f) => f.id === control.finding_ids[0]);
    expect(open).toHaveBeenCalledWith(expected);
  });

  it("explains a report without a compliance section", () => {
    const { container } = render(
      <CompliancePanel report={{ ...sample, compliance: undefined }} onOpenFinding={() => {}} />,
    );
    expect(container.textContent).toContain("No compliance section");
    // nothing to switch or filter
    expect(container.querySelector("table")).toBeNull();
  });
});
