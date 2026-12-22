import { beforeEach, describe, expect, it } from "vitest";
import { SAVED_QUERIES_KEY, queryLabel, readSavedQueries, removeQuery, saveQuery } from "./savedQueries";

describe("saved reach queries", () => {
  beforeEach(() => localStorage.clear());

  it("saves newest first and moves a repeat to the top", () => {
    saveQuery("starter-org", "who-can-reach", "admin");
    saveQuery("starter-org", "what-can", "alice");
    const again = saveQuery("starter-org", "who-can-reach", " admin ");
    expect(again.map((q) => q.label)).toEqual(["who can reach admin", "what can alice reach"]);
    expect(readSavedQueries()).toHaveLength(2);
  });

  it("keeps environments apart and removes by id", () => {
    saveQuery("a", "what-can", "alice");
    const [b] = saveQuery("b", "what-can", "alice");
    expect(readSavedQueries()).toHaveLength(2);
    expect(removeQuery(b.id).map((q) => q.environment)).toEqual(["a"]);
  });

  it("ignores malformed storage", () => {
    localStorage.setItem(SAVED_QUERIES_KEY, "{not json");
    expect(readSavedQueries()).toEqual([]);
    localStorage.setItem(SAVED_QUERIES_KEY, JSON.stringify([{ id: 1 }, "x", null]));
    expect(readSavedQueries()).toEqual([]);
  });

  it("labels both directions", () => {
    expect(queryLabel("who-can-reach", "kms")).toBe("who can reach kms");
    expect(queryLabel("what-can", "bob")).toBe("what can bob reach");
  });
});
