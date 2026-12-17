import {
  TOOLTIP_OFFSET,
  getTooltipPosition,
  placeTooltip,
} from "../../../src/components/dashboard/utils/tooltipPosition";

describe("getTooltipPosition", () => {
  const box = { width: 100, height: 200 };
  const viewport = { width: 800, height: 600 };

  test("places the box after the cursor", () => {
    expect(getTooltipPosition({ x: 50, y: 60 }, box, viewport)).toEqual({
      left: 50 + TOOLTIP_OFFSET,
      top: 60 + TOOLTIP_OFFSET,
    });
  });

  test("flips the box at the viewport edges", () => {
    expect(getTooltipPosition({ x: 780, y: 590 }, box, viewport)).toEqual({
      left: 780 - TOOLTIP_OFFSET - 100,
      top: 590 - TOOLTIP_OFFSET - 200,
    });
  });

  test("flips only the axis that would overflow", () => {
    expect(getTooltipPosition({ x: 780, y: 60 }, box, viewport)).toEqual({
      left: 780 - TOOLTIP_OFFSET - 100,
      top: 60 + TOOLTIP_OFFSET,
    });
  });

  test("never returns a negative position", () => {
    expect(
      getTooltipPosition({ x: 50, y: 60 }, box, { width: 80, height: 90 }),
    ).toEqual({ left: 0, top: 0 });
  });
});

describe("placeTooltip", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  test("positions the element within the viewport without the scrollbars", () => {
    const root = document.documentElement;
    vi.spyOn(root, "clientWidth", "get").mockReturnValue(800);
    vi.spyOn(root, "clientHeight", "get").mockReturnValue(600);
    const element = document.createElement("div");
    element.getBoundingClientRect = () => ({ width: 100, height: 200 });

    placeTooltip(element, { x: 790, y: 50 });
    expect(element.style.left).toBe(`${790 - TOOLTIP_OFFSET - 100}px`);
    expect(element.style.top).toBe(`${50 + TOOLTIP_OFFSET}px`);
  });
});
