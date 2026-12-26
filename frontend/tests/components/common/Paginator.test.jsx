import React from "react";
import "@testing-library/jest-dom";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import Paginator from "../../../src/components/common/gb-ui/components/table/Paginator";

const makePages = (count) =>
  Array.from({ length: count }, (unused, idx) => idx);

describe("Paginator", () => {
  test("renders all page buttons without ellipsis when total pages <= 5", () => {
    render(
      <Paginator
        pageOptions={makePages(5)}
        pageIndex={0}
        onPaginate={vi.fn()}
      />,
    );

    [1, 2, 3, 4, 5].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    expect(screen.queryByText("...")).not.toBeInTheDocument();
  });

  test("shows load-more ellipsis for 6 to 11 pages and reveals hidden pages on click", async () => {
    const user = userEvent.setup();
    render(
      <Paginator
        pageOptions={makePages(9)}
        pageIndex={0}
        onPaginate={vi.fn()}
      />,
    );

    [1, 2, 3, 4, 5].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "6" })).not.toBeInTheDocument();

    const loadMore = screen.getByTitle("load more");
    await user.click(loadMore.querySelector("button") || loadMore);

    [1, 2, 3, 4, 5, 6, 7, 8, 9].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    expect(screen.queryByText("...")).not.toBeInTheDocument();
  });

  test("reveals pages without skipping on first expand and slides a bounded window on subsequent clicks", async () => {
    const user = userEvent.setup();
    render(
      <Paginator
        pageOptions={makePages(20)}
        pageIndex={0}
        onPaginate={vi.fn()}
      />,
    );

    for (let pageNum = 1; pageNum <= 5; pageNum += 1) {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: "6" })).not.toBeInTheDocument();

    const clickLoadMore = async () => {
      const loadMoreItem = screen.getByTitle("load more");
      const target = loadMoreItem.querySelector("button, a") || loadMoreItem;
      await user.click(target);
    };

    await clickLoadMore();
    for (let pageNum = 1; pageNum <= 10; pageNum += 1) {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    }
    expect(
      screen.queryByRole("button", { name: "11" }),
    ).not.toBeInTheDocument();
    expect(screen.getByTitle("load more")).toBeInTheDocument();

    await clickLoadMore();
    [1, 2, 3, 4, 5, 11, 12, 13, 14, 15].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    [6, 7, 8, 9, 10, 16].forEach((pageNum) => {
      expect(
        screen.queryByRole("button", { name: String(pageNum) }),
      ).not.toBeInTheDocument();
    });
    expect(screen.getAllByText("...")).toHaveLength(2);
    expect(screen.getByTitle("load more")).toBeInTheDocument();

    await clickLoadMore();
    [1, 2, 3, 4, 5, 16, 17, 18, 19, 20].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    [11, 12, 13, 14, 15].forEach((pageNum) => {
      expect(
        screen.queryByRole("button", { name: String(pageNum) }),
      ).not.toBeInTheDocument();
    });
    expect(screen.queryByTitle("load more")).not.toBeInTheDocument();
    expect(screen.getByText("...")).toBeInTheDocument();
  });

  test("keeps rendered page count bounded on very large page sets", async () => {
    const user = userEvent.setup();
    render(
      <Paginator
        pageOptions={makePages(100)}
        pageIndex={0}
        onPaginate={vi.fn()}
      />,
    );

    const clickLoadMore = async () => {
      const loadMoreItem = screen.getByTitle("load more");
      const target = loadMoreItem.querySelector("button, a") || loadMoreItem;
      await user.click(target);
    };

    for (let step = 0; step < 5; step += 1) {
      await clickLoadMore();
    }

    [1, 2, 3, 4, 5, 26, 27, 28, 29, 30].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    expect(
      screen.queryByRole("button", { name: "25" }),
    ).not.toBeInTheDocument();
    expect(screen.getByTitle("load more")).toBeInTheDocument();
  });

  test("calls onPaginate with zero-based page index when clicking a page, first, or last", async () => {
    const user = userEvent.setup();
    const onPaginate = vi.fn();
    render(
      <Paginator
        pageOptions={makePages(12)}
        pageIndex={4}
        onPaginate={onPaginate}
      />,
    );

    await user.click(screen.getByRole("button", { name: "3" }));
    expect(onPaginate).toHaveBeenCalledWith(2);

    await user.click(screen.getByRole("button", { name: /first/i }));
    expect(onPaginate).toHaveBeenCalledWith(0);

    await user.click(screen.getByRole("button", { name: /last/i }));
    expect(onPaginate).toHaveBeenCalledWith(11);
  });

  test("renders pages 1 to 5, ellipsis, and last button initially for 12 pages", () => {
    render(
      <Paginator
        pageOptions={makePages(12)}
        pageIndex={0}
        onPaginate={vi.fn()}
      />,
    );

    [1, 2, 3, 4, 5].forEach((pageNum) => {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    });
    expect(screen.queryByRole("button", { name: "6" })).not.toBeInTheDocument();
    expect(screen.getByTitle("load more")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /last/i })).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /first/i }),
    ).not.toBeInTheDocument();
  });

  test("resets expanded page slice when pageIndex changes", async () => {
    const user = userEvent.setup();
    const pages = makePages(20);
    const { rerender } = render(
      <Paginator pageOptions={pages} pageIndex={0} onPaginate={vi.fn()} />,
    );

    const loadMoreItem = screen.getByTitle("load more");
    await user.click(loadMoreItem.querySelector("button, a") || loadMoreItem);
    expect(screen.getByRole("button", { name: "10" })).toBeInTheDocument();

    rerender(
      <Paginator pageOptions={pages} pageIndex={7} onPaginate={vi.fn()} />,
    );

    for (let pageNum = 3; pageNum <= 12; pageNum += 1) {
      expect(
        screen.getByRole("button", { name: String(pageNum) }),
      ).toBeInTheDocument();
    }
    expect(screen.queryByRole("button", { name: "2" })).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "13" }),
    ).not.toBeInTheDocument();
    expect(screen.getByTitle("load more")).toBeInTheDocument();
  });
});
