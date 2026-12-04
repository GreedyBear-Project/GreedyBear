import React from "react";
import PropTypes from "prop-types";

// number of feed types listed by name, the rest are summed up
export const TOOLTIP_MAX_TYPES = 6;
const CURSOR_OFFSET = 10;

/**
 * Splits the entries of one bar into the rows to list and a summary of the rest.
 * Entries without IOCs are dropped. The largest entries are kept, but they stay
 * in the order of the chart series, so rows match the bar segments.
 */
export function summarizeEntries(entries, maxRows = TOOLTIP_MAX_TYPES) {
  const nonZero = entries.filter((entry) => entry.value > 0);
  const largest = new Set(
    [...nonZero].sort((a, b) => b.value - a.value).slice(0, maxRows),
  );
  const sum = (list) => list.reduce((acc, entry) => acc + entry.value, 0);
  const others = nonZero.filter((entry) => !largest.has(entry));
  return {
    rows: nonZero.filter((entry) => largest.has(entry)),
    othersCount: others.length,
    othersSum: sum(others),
    total: sum(nonZero),
  };
}

/**
 * Places a box next to the cursor, flipping it to the other side when it would
 * leave the window. All values are in viewport pixels.
 */
export function getTooltipPosition(cursor, box, viewport) {
  const place = (point, size, limit) => {
    const after = point + CURSOR_OFFSET;
    if (after + size <= limit) return after;
    return Math.max(0, point - CURSOR_OFFSET - size);
  };
  return {
    left: place(cursor.x, box.width, viewport.width),
    top: place(cursor.y, box.height, viewport.height),
  };
}

/**
 * Tooltip of the "Feeds: Types" chart. It is meant to be portalled to the
 * document body, so the dashboard card cannot clip it, and therefore has to
 * position itself relative to the chart referenced by `chartRef`.
 */
export function FeedsTypesTooltip({
  chartRef,
  active = false,
  payload = [],
  label = "",
  coordinate = undefined,
  accessibilityLayer = false,
}) {
  const boxRef = React.useRef(null);

  React.useLayoutEffect(() => {
    const box = boxRef.current;
    const chart = chartRef.current;
    if (!box || !chart || !coordinate) return;
    const chartRect = chart.getBoundingClientRect();
    const { left, top } = getTooltipPosition(
      { x: chartRect.left + coordinate.x, y: chartRect.top + coordinate.y },
      box.getBoundingClientRect(),
      {
        width: document.documentElement.clientWidth,
        height: document.documentElement.clientHeight,
      },
    );
    box.style.left = `${left + window.scrollX}px`;
    box.style.top = `${top + window.scrollY}px`;
  });

  if (!active || !payload?.length) return null;

  const { rows, othersCount, othersSum, total } = summarizeEntries(payload);

  return (
    <div
      ref={boxRef}
      className="feeds-types-tooltip"
      {...(accessibilityLayer && { role: "status", "aria-live": "assertive" })}
    >
      <p className="mb-1">{label}</p>
      <ul className="list-unstyled mb-0">
        {rows.map((entry) => (
          <li key={entry.name} style={{ color: entry.color }}>
            {entry.name} : {entry.value}
          </li>
        ))}
        {othersCount > 0 && (
          <li className="text-muted">
            +{othersCount} {othersCount === 1 ? "other" : "others"} :{" "}
            {othersSum}
          </li>
        )}
        <li className="border-top mt-1 pt-1 fw-bold">Total : {total}</li>
      </ul>
    </div>
  );
}

FeedsTypesTooltip.propTypes = {
  chartRef: PropTypes.shape({ current: PropTypes.instanceOf(Element) })
    .isRequired,
  active: PropTypes.bool,
  payload: PropTypes.arrayOf(
    PropTypes.shape({
      name: PropTypes.string,
      value: PropTypes.number,
      color: PropTypes.string,
    }),
  ),
  label: PropTypes.oneOfType([PropTypes.string, PropTypes.number]),
  coordinate: PropTypes.shape({ x: PropTypes.number, y: PropTypes.number }),
  accessibilityLayer: PropTypes.bool,
};
