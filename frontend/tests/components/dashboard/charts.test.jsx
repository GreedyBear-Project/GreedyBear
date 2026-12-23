import React from "react";
import "@testing-library/jest-dom";
import { render, screen, waitFor } from "@testing-library/react";
import axios from "axios";

import {
  FeedsSourcesChart,
  FeedsDownloadsChart,
  EnrichmentSourcesChart,
  EnrichmentRequestsChart,
  FeedsTypesChart,
  FEED_TYPE_COLORS,
} from "../../../src/components/dashboard/utils/charts";

import {
  FEEDS_STATISTICS_SOURCES_URI,
  FEEDS_STATISTICS_DOWNLOADS_URI,
  ENRICHMENT_STATISTICS_SOURCES_URI,
  ENRICHMENT_STATISTICS_REQUESTS_URI,
  FEEDS_STATISTICS_TYPES_URI,
} from "../../../src/constants/api";

import { clearWidgetDataCache } from "../../../src/hooks/useWidgetData";

vi.mock("axios");

vi.mock("../../../src/components/common/gb-ui/index", () => ({
  useTimePickerStore: () => ({ range: "7d", dateFormat: "yyyy-MM-dd" }),
}));

vi.mock("recharts", async (importOriginal) => {
  const original = await importOriginal();
  return {
    ...original,
    ResponsiveContainer: ({ children, height }) => (
      <div data-testid="responsive-container" style={{ width: 800, height }}>
        {React.cloneElement(React.Children.only(children), {
          width: 800,
          height,
        })}
      </div>
    ),
    ComposedChart: ({ children, reverseStackOrder }) => (
      <div
        data-testid="composed-chart"
        data-reverse-stack-order={String(Boolean(reverseStackOrder))}
      >
        {children}
      </div>
    ),
    BarChart: ({ children }) => <div data-testid="bar-chart">{children}</div>,
    Bar: ({ dataKey, name, fill }) => (
      <div data-testid={`bar-${name ?? dataKey}`} data-fill={fill} />
    ),
    Area: ({ dataKey }) => <div data-testid={`area-${dataKey}`} />,
    XAxis: () => null,
    YAxis: () => null,
    CartesianGrid: () => null,
    Legend: () => null,
    Tooltip: ({ portal, content }) => (
      <div
        data-testid="tooltip"
        data-in-body={String(portal === document.body)}
      >
        {content &&
          React.cloneElement(content, {
            active: true,
            payload: [{ name: "cowrie", value: 100, color: "#aabbcc" }],
            coordinate: { x: 0, y: 0 },
          })}
      </div>
    ),
    Cell: () => null,
  };
});

const ONE_DAY_FEED = [{ date: "2024-01-01", Sources: 10, Downloads: 5 }];
const ONE_DAY_TYPES = [
  { date: "2024-01-01", counts: { cowrie: 100, honeytrap: 50 } },
];
const ONE_DAY_ENRICHMENT = [{ date: "2024-01-01", Sources: 3, Requests: 9 }];

describe("Charts Components", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    clearWidgetDataCache();
  });

  test("createAreaChart sets correct displayName", () => {
    expect(FeedsSourcesChart.displayName).toBe("FeedsSourcesChart");
    expect(FeedsDownloadsChart.displayName).toBe("FeedsDownloadsChart");
    expect(EnrichmentSourcesChart.displayName).toBe("EnrichmentSourcesChart");
    expect(EnrichmentRequestsChart.displayName).toBe("EnrichmentRequestsChart");
  });

  test("shows loading state initially", () => {
    axios.get.mockReturnValue(new Promise(() => {}));
    render(<FeedsSourcesChart />);
    expect(screen.getByText("Loading…")).toBeInTheDocument();
  });

  test("FeedsSourcesChart fetches the correct endpoint", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsSourcesChart />);
    await waitFor(() =>
      expect(axios.get).toHaveBeenCalledWith(
        FEEDS_STATISTICS_SOURCES_URI,
        expect.objectContaining({
          params: expect.objectContaining({ range: "7d" }),
        }),
      ),
    );
  });

  test("FeedsDownloadsChart fetches the correct endpoint", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsDownloadsChart />);
    await waitFor(() =>
      expect(axios.get).toHaveBeenCalledWith(
        FEEDS_STATISTICS_DOWNLOADS_URI,
        expect.anything(),
      ),
    );
  });

  test("EnrichmentSourcesChart fetches the correct endpoint", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_ENRICHMENT });
    render(<EnrichmentSourcesChart />);
    await waitFor(() =>
      expect(axios.get).toHaveBeenCalledWith(
        ENRICHMENT_STATISTICS_SOURCES_URI,
        expect.anything(),
      ),
    );
  });

  test("EnrichmentRequestsChart fetches the correct endpoint", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_ENRICHMENT });
    render(<EnrichmentRequestsChart />);
    await waitFor(() =>
      expect(axios.get).toHaveBeenCalledWith(
        ENRICHMENT_STATISTICS_REQUESTS_URI,
        expect.anything(),
      ),
    );
  });

  test("FeedsTypesChart fetches the correct endpoint", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(axios.get).toHaveBeenCalledWith(
        FEEDS_STATISTICS_TYPES_URI,
        expect.anything(),
      ),
    );
  });

  test("FeedsTypesChart reverses stack order so the bar matches the tooltip order", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("composed-chart")).toHaveAttribute(
        "data-reverse-stack-order",
        "true",
      ),
    );
  });

  test("FeedsTypesChart renders its tooltip outside the card", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("tooltip")).toHaveAttribute(
        "data-in-body",
        "true",
      ),
    );
  });

  test("FeedsTypesChart uses its own tooltip and gives it the chart position", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    expect(await screen.findByText("Total : 100")).toBeInTheDocument();
    // only positioned if the chart reference is set
    expect(screen.getByTestId("tooltip").firstChild.style.left).not.toBe("");
  });

  test("FeedsSourcesChart keeps its tooltip inside the chart", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsSourcesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("tooltip")).toHaveAttribute(
        "data-in-body",
        "false",
      ),
    );
  });

  test("FeedsSourcesChart does not reverse stack order", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsSourcesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("composed-chart")).toHaveAttribute(
        "data-reverse-stack-order",
        "false",
      ),
    );
  });

  test("FeedsSourcesChart renders an Area for each colorMap key in its slice", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsSourcesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("responsive-container")).toBeInTheDocument(),
    );
    // FEED_COLOR_MAP slice [0,1] => first key is "Sources"
    expect(screen.getByTestId("area-Sources")).toBeInTheDocument();
  });

  test("FeedsDownloadsChart renders an Area for its colorMap slice", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsDownloadsChart />);
    await waitFor(() =>
      expect(screen.getByTestId("responsive-container")).toBeInTheDocument(),
    );
    // FEED_COLOR_MAP slice [1,2] => second key is "Downloads"
    expect(screen.getByTestId("area-Downloads")).toBeInTheDocument();
  });

  test("FeedsSourcesChart renders a chart after data loads", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_FEED });
    render(<FeedsSourcesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("responsive-container")).toBeInTheDocument(),
    );
  });

  test("FeedsTypesChart renders a Bar for each feed type key", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    await waitFor(() => {
      expect(screen.getByTestId("bar-cowrie")).toBeInTheDocument();
      expect(screen.getByTestId("bar-honeytrap")).toBeInTheDocument();
    });
  });

  test("FeedsTypesChart renders bars alphabetically by name", async () => {
    axios.get.mockResolvedValue({
      data: [
        { date: "2024-01-01", counts: { tanner: 1, cowrie: 2, ciscoasa: 3 } },
      ],
    });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(
        screen
          .getAllByTestId(/^bar-/)
          .map((bar) => bar.getAttribute("data-testid")),
      ).toEqual(["bar-ciscoasa", "bar-cowrie", "bar-tanner"]),
    );
  });

  test("FeedsTypesChart renders a chart after data loads", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("responsive-container")).toBeInTheDocument(),
    );
  });

  test("FeedsTypesChart shows empty-state for no data", async () => {
    axios.get.mockResolvedValue({ data: [] });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(
        screen.getByText("No data in the selected range."),
      ).toBeInTheDocument(),
    );
  });

  test("FeedsTypesChart only reads feed types from first element of respData", async () => {
    // Second element introduces a "telnet" key absent from the first element.
    // The chart must only create Bars for keys found in respData[0].counts.
    axios.get.mockResolvedValue({
      data: [
        { date: "2024-01-01", counts: { ssh: 5 } },
        { date: "2024-01-02", counts: { ssh: 8, telnet: 3 } },
      ],
    });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("bar-ssh")).toBeInTheDocument(),
    );
    expect(screen.queryByTestId("bar-telnet")).not.toBeInTheDocument();
  });

  test("FeedsTypesChart supports a honeypot named date", async () => {
    axios.get.mockResolvedValue({
      data: [{ date: "2024-01-01", counts: { date: 7 } }],
    });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("bar-date")).toBeInTheDocument(),
    );
  });

  test("FEED_TYPE_COLORS contains 64 unique valid hsla colors", () => {
    expect(FEED_TYPE_COLORS).toHaveLength(64);
    expect(new Set(FEED_TYPE_COLORS).size).toBe(64);
    for (const color of FEED_TYPE_COLORS) {
      const match = color.match(/^hsla\((\d+),70%,(\d+)%,0\.8\)$/);
      expect(match).not.toBeNull();
      const hue = Number(match[1]);
      expect(hue).toBeGreaterThanOrEqual(0);
      expect(hue).toBeLessThan(360);
    }
  });

  test("FeedsTypesChart uses consistent sorted-index colors", async () => {
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    const first = render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("bar-cowrie")).toBeInTheDocument(),
    );
    expect(screen.getByTestId("bar-cowrie")).toHaveAttribute(
      "data-fill",
      FEED_TYPE_COLORS[0],
    );
    expect(screen.getByTestId("bar-honeytrap")).toHaveAttribute(
      "data-fill",
      FEED_TYPE_COLORS[1],
    );
    expect(FEED_TYPE_COLORS[0]).not.toBe(FEED_TYPE_COLORS[1]);
    first.unmount();

    clearWidgetDataCache();
    axios.get.mockResolvedValue({ data: ONE_DAY_TYPES });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("bar-cowrie")).toBeInTheDocument(),
    );
    expect(screen.getByTestId("bar-cowrie")).toHaveAttribute(
      "data-fill",
      FEED_TYPE_COLORS[0],
    );
    expect(screen.getByTestId("bar-honeytrap")).toHaveAttribute(
      "data-fill",
      FEED_TYPE_COLORS[1],
    );
  });

  test("FeedsTypesChart wraps colors beyond 64 feed types", async () => {
    const counts = Object.fromEntries(
      Array.from({ length: 70 }, (_, i) => [
        `hp-${String(i).padStart(2, "0")}`,
        i + 1,
      ]),
    );
    axios.get.mockResolvedValue({ data: [{ date: "2024-01-01", counts }] });
    render(<FeedsTypesChart />);
    await waitFor(() =>
      expect(screen.getByTestId("bar-hp-00")).toBeInTheDocument(),
    );
    for (let i = 0; i < 70; i++) {
      const bar = screen.getByTestId(`bar-hp-${String(i).padStart(2, "0")}`);
      expect(bar.getAttribute("data-fill")).toMatch(
        /^hsla\(\d+,70%,\d+%,0\.8\)$/,
      );
    }
    const firstColor = screen
      .getByTestId("bar-hp-00")
      .getAttribute("data-fill");
    expect(screen.getByTestId("bar-hp-64")).toHaveAttribute(
      "data-fill",
      firstColor,
    );
  });
});
