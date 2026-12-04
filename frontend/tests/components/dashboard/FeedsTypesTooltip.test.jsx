import React from "react";
import "@testing-library/jest-dom";
import { render, screen } from "@testing-library/react";

import {
  FeedsTypesTooltip,
  TOOLTIP_MAX_TYPES,
  getTooltipPosition,
  summarizeEntries,
} from "../../../src/components/dashboard/utils/FeedsTypesTooltip";

const entries = (values) =>
  Object.entries(values).map(([name, value]) => ({
    name,
    value,
    color: "#aabbcc",
  }));

// 2 empty types and TOOLTIP_MAX_TYPES + 2 types with IOCs, in series order
const MANY_TYPES = entries({
  adbhoney: 1,
  ciscoasa: 0,
  conpot: 40,
  cowrie: 900,
  dionaea: 70,
  elasticpot: 2,
  h0neytr4p: 0,
  heralding: 60,
  mailoney: 50,
  tanner: 300,
});

describe("summarizeEntries", () => {
  test("keeps N between 4 and 8", () => {
    expect(TOOLTIP_MAX_TYPES).toBeGreaterThanOrEqual(4);
    expect(TOOLTIP_MAX_TYPES).toBeLessThanOrEqual(8);
  });

  test("keeps the largest types in series order and sums up the rest", () => {
    const result = summarizeEntries(MANY_TYPES, 4);
    expect(result.rows.map((row) => row.name)).toEqual([
      "cowrie",
      "dionaea",
      "heralding",
      "tanner",
    ]);
    expect(result.othersCount).toBe(4);
    expect(result.othersSum).toBe(93);
    expect(result.total).toBe(1423);
  });

  test("never lists types without IOCs", () => {
    const result = summarizeEntries(entries({ cowrie: 3, tanner: 0 }));
    expect(result.rows.map((row) => row.name)).toEqual(["cowrie"]);
    expect(result.othersCount).toBe(0);
  });
});

describe("getTooltipPosition", () => {
  const box = { width: 100, height: 200 };
  const viewport = { width: 800, height: 600 };

  test("places the box after the cursor", () => {
    expect(getTooltipPosition({ x: 50, y: 60 }, box, viewport)).toEqual({
      left: 60,
      top: 70,
    });
  });

  test("flips the box at the window edges", () => {
    expect(getTooltipPosition({ x: 780, y: 590 }, box, viewport)).toEqual({
      left: 670,
      top: 380,
    });
  });

  test("never returns a negative position", () => {
    expect(
      getTooltipPosition({ x: 50, y: 60 }, box, { width: 80, height: 90 }),
    ).toEqual({ left: 0, top: 0 });
  });
});

describe("FeedsTypesTooltip", () => {
  const chartRef = { current: null };
  const rowTexts = () =>
    screen.getAllByRole("listitem").map((item) => item.textContent);

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  test("lists N types, the others and the total", () => {
    render(
      <FeedsTypesTooltip
        chartRef={chartRef}
        active
        label="2026-11-25"
        payload={MANY_TYPES}
      />,
    );
    expect(screen.getByText("2026-11-25")).toBeInTheDocument();
    expect(rowTexts()).toEqual([
      "conpot : 40",
      "cowrie : 900",
      "dionaea : 70",
      "heralding : 60",
      "mailoney : 50",
      "tanner : 300",
      "+2 others : 3",
      "Total : 1423",
    ]);
  });

  test("omits the others row when every type fits", () => {
    render(
      <FeedsTypesTooltip
        chartRef={chartRef}
        active
        payload={entries({ cowrie: 3, tanner: 4 })}
      />,
    );
    expect(rowTexts()).toEqual(["cowrie : 3", "tanner : 4", "Total : 7"]);
  });

  test("uses the singular for a single other type", () => {
    const payload = entries(
      Object.fromEntries(
        Array.from({ length: TOOLTIP_MAX_TYPES + 1 }, (_, i) => [
          `type${i}`,
          i + 1,
        ]),
      ),
    );
    render(<FeedsTypesTooltip chartRef={chartRef} active payload={payload} />);
    expect(screen.getByText("+1 other : 1")).toBeInTheDocument();
  });

  test("is placed next to the cursor on a scrolled page", () => {
    const root = document.documentElement;
    vi.spyOn(root, "clientWidth", "get").mockReturnValue(800);
    vi.spyOn(root, "clientHeight", "get").mockReturnValue(600);
    vi.stubGlobal("scrollX", 5);
    vi.stubGlobal("scrollY", 1000);
    const chart = document.createElement("div");
    chart.getBoundingClientRect = () => ({ left: 100, top: 200 });

    const { container } = render(
      <FeedsTypesTooltip
        chartRef={{ current: chart }}
        active
        payload={MANY_TYPES}
        coordinate={{ x: 30, y: 40 }}
      />,
    );
    // chart + coordinate + cursor offset (10) + scroll
    expect(container.firstChild.style.left).toBe("145px");
    expect(container.firstChild.style.top).toBe("1250px");
  });

  test("renders nothing when inactive", () => {
    const { container } = render(
      <FeedsTypesTooltip chartRef={chartRef} payload={MANY_TYPES} />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
