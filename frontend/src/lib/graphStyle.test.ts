import { describe, expect, it } from "vitest";
import {
  CLOUD_COLORS,
  COLORS,
  USAGE_STYLE,
  cloudsOf,
  edgeStyle,
  hasBridges,
  hasUsage,
  nodeColor,
  usageCounts,
} from "./graphStyle";
import { federatedSample, sample, usageSample } from "../test/dom";

describe("node colors", () => {
  it("colors by type by default", () => {
    expect(nodeColor({ kind: "identity", type: "user" })).toBe(COLORS.identity);
    expect(nodeColor({ kind: "identity", type: "role" })).toBe(COLORS.role);
    expect(nodeColor({ kind: "identity", type: "group" })).toBe(COLORS.role);
    expect(nodeColor({ kind: "identity", type: "serviceaccount" })).toBe(COLORS.service);
    expect(nodeColor({ kind: "identity", type: "external" })).toBe(COLORS.external);
    expect(nodeColor({ kind: "resource", sensitivity: "none" })).toBe(COLORS.resource);
    expect(nodeColor({ kind: "summary" })).toBe(COLORS.summary);
  });

  it("colors by cloud on request, keeping sensitive resources red", () => {
    expect(nodeColor({ kind: "identity", type: "serviceaccount", cloud: "k8s" }, "cloud")).toBe(
      CLOUD_COLORS.k8s,
    );
    expect(nodeColor({ kind: "identity", type: "role", cloud: "aws" }, "cloud")).toBe(CLOUD_COLORS.aws);
    expect(nodeColor({ kind: "resource", sensitivity: "pii", cloud: "aws" }, "cloud")).toBe(
      COLORS.resourceSensitive,
    );
    // an unknown cloud falls back to the type color
    expect(nodeColor({ kind: "identity", type: "role", cloud: "oci" }, "cloud")).toBe(COLORS.role);
  });
});

describe("edge styles", () => {
  it("uses usage colors only under the overlay", () => {
    expect(edgeStyle({ usage: "exercised" }, true)).toEqual({
      color: USAGE_STYLE.exercised.color,
      size: USAGE_STYLE.exercised.size,
    });
    expect(edgeStyle({ usage: "exercised" }, false).color).toBe(COLORS.mutedEdge);
    expect(edgeStyle({}, true).color).toBe(COLORS.mutedEdge);
  });

  it("highlights cross-cloud bridges", () => {
    expect(edgeStyle({ bridge: true }, false).color).toBe(COLORS.bridgeEdge);
    expect(edgeStyle({ bridge: true, usage: "unused" }, true).color).toBe(USAGE_STYLE.unused.color);
  });
});

describe("graph facts", () => {
  it("finds the clouds and bridges of a federated report", () => {
    expect(cloudsOf(federatedSample.graph)).toEqual(["aws", "k8s"]);
    expect(hasBridges(federatedSample.graph)).toBe(true);
    expect(hasBridges(sample.graph)).toBe(false);
    expect(cloudsOf(sample.graph)).toEqual([]);
  });

  it("counts usage statuses when the report has them", () => {
    expect(hasUsage(sample.graph)).toBe(false);
    expect(hasUsage(usageSample.graph)).toBe(true);
    const counts = usageCounts(usageSample.graph);
    expect(counts.exercised).toBeGreaterThan(0);
    expect(counts.unused).toBeGreaterThan(0);
    expect(Object.values(counts).reduce((a, b) => a + b, 0)).toBeLessThanOrEqual(
      usageSample.graph.edges.length,
    );
  });
});
