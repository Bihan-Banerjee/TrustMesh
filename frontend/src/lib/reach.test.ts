import { describe, expect, it } from "vitest";
import { UnknownNodeError, adminIds, resolveNode, runReach } from "./reach";
import { federatedSample, sample } from "../test/dom";

const ACCOUNT = "arn:aws:iam::111122223333";
const tail = (id: string) => id.split(":").pop();

// The expected answers come from the server's query engine
// (trustmesh.reach.query.run_query on the starter org), so the offline walk and
// GET /environments/{id}/query/reach agree.

describe("offline reach queries", () => {
  it("treats reach-admin targets as admin-equivalent", () => {
    expect([...adminIds(sample)].sort()).toEqual([`${ACCOUNT}:role/admin`, `${ACCOUNT}:role/partner-access`]);
  });

  it("answers who can reach admin like the server", () => {
    const r = runReach(sample, "who-can-reach", "admin");
    expect(r.subject).toBe(`${ACCOUNT}:role/admin`);
    expect(r.hits.map((h) => [tail(h.node_id), h.hops, h.admin])).toEqual([
      ["role/ci-deployer", 1, false],
      ["root", 1, false],
      ["user/alice", 2, false],
      ["role/partner-access", 0, true],
    ]);
    const alice = r.hits.find((h) => h.label === "alice")!;
    expect(alice.via.map((s) => s.dst_label)).toEqual(["ci-deployer", "admin"]);
    expect(alice.via[0].granted_by.length).toBeGreaterThan(0);
  });

  it("answers what alice can reach like the server", () => {
    const r = runReach(sample, "what-can", "alice");
    expect(r.admin).toBe(true);
    expect(r.hits.map((h) => [tail(h.node_id), h.hops, h.admin])).toEqual([
      ["role/ci-deployer", 1, false],
      ["role/admin", 2, true],
      ["key/2f9d", 2, false],
      ["acme-data-lake", 1, false],
    ]);
    expect(r.count).toBe(4);
  });

  it("resolves names and refuses unknown or ambiguous ones", () => {
    expect(resolveNode(sample.graph, `${ACCOUNT}:user/alice`)).toBe(`${ACCOUNT}:user/alice`);
    expect(resolveNode(sample.graph, "ALICE")).toBe(`${ACCOUNT}:user/alice`);
    expect(() => resolveNode(sample.graph, "nobody")).toThrow(UnknownNodeError);
    expect(() => resolveNode(sample.graph, "  ")).toThrow(/enter a principal/);
    const twin = {
      ...sample.graph,
      nodes: [
        ...sample.graph.nodes,
        { key: "arn:aws:iam::999999999999:user/alice", attributes: { label: "alice", kind: "identity" as const } },
      ],
    };
    expect(() => resolveNode(twin, "alice")).toThrow(/matches 2 nodes/);
  });

  it("needs a principal for what-can", () => {
    expect(() => runReach(sample, "what-can", "acme-data-lake")).toThrow(/is a resource/);
  });

  it("walks across cloud bridges in a federated graph", () => {
    const admins = [...adminIds(federatedSample)];
    expect(admins.length).toBeGreaterThan(0);
    const r = runReach(federatedSample, "who-can-reach", admins[0]);
    expect(r.hits.some((h) => h.node_id.startsWith("k8s:"))).toBe(true);
  });
});
