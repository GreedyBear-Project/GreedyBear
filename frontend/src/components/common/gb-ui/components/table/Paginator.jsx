import React from "react";
import { Pagination, PaginationItem, PaginationLink } from "reactstrap";

// constants
const INITIAL_SLICE = 5;
const ELLIPSES_TEXT = "...";

// component
function Paginator(props) {
  const { pageOptions, onPaginate, pageIndex, ...rest } = props;

  const [slice, setSlice] = React.useState(INITIAL_SLICE);

  React.useEffect(() => {
    setSlice(INITIAL_SLICE);
  }, [pageIndex, pageOptions.length]);

  const numPages = pageOptions.length - 1;
  const lowerSlice = Math.max(pageIndex - INITIAL_SLICE, 0);
  const upperSlice = Math.min(pageIndex + slice, pageOptions.length);
  const slicedPages = pageOptions.slice(lowerSlice, upperSlice);

  return (
    <Pagination aria-label="Data Table Pagination" {...rest}>
      {/* first */}
      {pageIndex !== 0 && (
        <PaginationItem>
          <PaginationLink first onClick={() => onPaginate(0)} />
        </PaginationItem>
      )}
      {/* nums */}
      {slicedPages.map((i) => (
        <PaginationItem active={i === pageIndex} key={i}>
          <PaginationLink onClick={() => onPaginate(i)}>{i + 1}</PaginationLink>
        </PaginationItem>
      ))}
      {/* ellipses */}
      {upperSlice < pageOptions.length && (
        <PaginationItem
          title="load more"
          onClick={() => setSlice((s) => s + INITIAL_SLICE)}
        >
          <PaginationLink>{ELLIPSES_TEXT}</PaginationLink>
        </PaginationItem>
      )}
      {/* last */}
      {pageIndex !== numPages && (
        <PaginationItem>
          <PaginationLink last onClick={() => onPaginate(numPages)} />
        </PaginationItem>
      )}
    </Pagination>
  );
}

export default React.memo(Paginator);
