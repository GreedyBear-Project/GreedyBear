// gap between the cursor and a tooltip
export const TOOLTIP_OFFSET = 14;

/**
 * Places a box next to the cursor, flipping it to the other side when it would
 * leave the viewport. All values are in viewport pixels.
 */
export function getTooltipPosition(cursor, box, viewport) {
  const place = (point, size, limit) => {
    const after = point + TOOLTIP_OFFSET;
    if (after + size <= limit) return after;
    return Math.max(0, point - TOOLTIP_OFFSET - size);
  };
  return {
    left: place(cursor.x, box.width, viewport.width),
    top: place(cursor.y, box.height, viewport.height),
  };
}

/**
 * Moves a `position: fixed` tooltip element next to the cursor, given in
 * viewport pixels. The viewport excludes the scrollbars, so the tooltip never
 * ends up below them.
 */
export function placeTooltip(element, cursor) {
  const { left, top } = getTooltipPosition(
    cursor,
    element.getBoundingClientRect(),
    {
      width: document.documentElement.clientWidth,
      height: document.documentElement.clientHeight,
    },
  );
  element.style.left = `${left}px`;
  element.style.top = `${top}px`;
}
