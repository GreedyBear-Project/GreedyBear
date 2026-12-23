import React from "react";
import { useSearchParams } from "react-router-dom";

import useAsyncDebounce from "../../hooks/useAsyncDebounce";

import {
  serializeFilterParams,
  deserializeFilterParams,
  serializeSortByParams,
  deserializeSortByParams,
} from "./queryParamsUtils";

function useTableSearchParams() {
  const [searchParams, setSearchParams] = useSearchParams();
  const updateSearchParams = React.useCallback(
    (values, removedKeys = []) =>
      setSearchParams(
        (current) => {
          const next = new URLSearchParams(current);
          removedKeys.forEach((key) => next.delete(key));
          Object.entries(values).forEach(([key, value]) =>
            next.set(key, value),
          );
          return next;
        },
        { replace: true },
      ),
    [setSearchParams],
  );
  return [searchParams, updateSearchParams];
}

export function useTableFilters(defaultValues) {
  const [searchParams, updateSearchParams] = useTableSearchParams();
  const filters = React.useMemo(
    () =>
      Object.fromEntries(
        Object.entries(defaultValues).map(([key, fallback]) => [
          key,
          searchParams.get(key) || fallback,
        ]),
      ),
    [defaultValues, searchParams],
  );
  const applyFilters = React.useCallback(
    (values, extraRemovedKeys = []) => {
      const removedKeys = Array.isArray(extraRemovedKeys)
        ? extraRemovedKeys
        : [];
      const applied = {};
      for (const [key, fallback] of Object.entries(defaultValues)) {
        const value = values[key]?.trim();
        if (value && value !== fallback) applied[key] = value;
      }
      updateSearchParams(applied, [
        "page",
        ...Object.keys(defaultValues),
        ...removedKeys,
      ]);
    },
    [defaultValues, updateSearchParams],
  );
  const resetFilters = React.useCallback(
    () =>
      updateSearchParams({}, [
        "page",
        "ordering",
        ...Object.keys(defaultValues),
      ]),
    [defaultValues, updateSearchParams],
  );
  return {
    filters,
    applyFilters,
    resetFilters,
    hasOrdering: searchParams.has("ordering"),
  };
}

function useQueryParamsTable(columns) {
  const [searchParams, updateSearchParams] = useTableSearchParams();
  const params = React.useMemo(
    () => Object.fromEntries(searchParams),
    [searchParams],
  );
  const columnFilterKeys = React.useMemo(
    () =>
      (columns || [])
        .filter((column) => column.Filter)
        .map((column) => column.id || column.accessor),
    [columns],
  );
  const tableInitialState = React.useMemo(() => {
    const { ordering, page, ...filters } = params;
    return {
      pageIndex: page ? parseInt(page - 1, 10) : 0,
      sortBy: ordering ? deserializeSortByParams(ordering) : [],
      filters: deserializeFilterParams(filters).filter(({ id }) =>
        columnFilterKeys.includes(id),
      ),
    };
  }, [columnFilterKeys, params]);

  const onPageChange = useAsyncDebounce((page) => updateSearchParams({ page }));
  const onTableFilterDebounced = useAsyncDebounce(
    (filters) =>
      updateSearchParams(serializeFilterParams(filters), [
        "page",
        ...columnFilterKeys,
      ]),
    500,
  );
  const onTableSortChange = useAsyncDebounce((sortBy) =>
    updateSearchParams(
      sortBy.length ? { ordering: serializeSortByParams(sortBy) } : {},
      ["ordering"],
    ),
  );

  const tableStateReducer = React.useCallback(
    (newState, action) => {
      const filters = newState?.filters || newState?.columnFilters || [];
      const sortBy = newState?.sortBy || newState?.sorting || [];
      const pageIndex =
        typeof action?.pageIndex === "number"
          ? action.pageIndex
          : newState?.pageIndex || newState?.pagination?.pageIndex || 0;

      switch (action.type) {
        case "gotoPage":
          onPageChange(pageIndex + 1);
          break;
        case "setFilter":
          onTableFilterDebounced(filters);
          break;
        case "toggleSortBy":
          onTableSortChange(sortBy);
          break;
        default:
          break;
      }

      return newState;
    },
    [onPageChange, onTableFilterDebounced, onTableSortChange],
  );

  return [params, tableInitialState, tableStateReducer];
}

export default useQueryParamsTable;
