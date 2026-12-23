import React from "react";
import { Container, Button, Col, Label, FormGroup, Row } from "reactstrap";
import { VscJson } from "react-icons/vsc";
import { TbLicense } from "react-icons/tb";
import { MdFilterAltOff } from "react-icons/md";
import { useLocation } from "react-router-dom";
import { FEEDS_BASE_URI, HONEYPOT_URI } from "../../constants/api";
import {
  ContentSection,
  Select,
  useAxiosComponentLoader,
  useDataTable,
  useTableFilters,
} from "../common/gb-ui/index";
import { MultiSelectDropdown } from "./MultiSelectDropdown";
import { Form, Formik } from "formik";
import { feedsTableColumns } from "./tableColumns";
import { FEEDS_LICENSE } from "../../constants";

// constants
const attackTypeChoices = [
  { label: "All", value: "all" },
  { label: "Scanner", value: "scanner" },
  { label: "Payload request", value: "payload_request" },
];

const iocTypeChoices = [
  { label: "All", value: "all" },
  { label: "IP addresses", value: "ip" },
  { label: "Domains", value: "domain" },
];

const prioritizationChoices = [
  { label: "Recent", value: "recent" },
  { label: "Persistent", value: "persistent" },
  { label: "Likely to recur", value: "likely_to_recur" },
  { label: "Most expected hits", value: "most_expected_hits" },
];

const DEFAULT_VALUES = Object.freeze({
  feed_type: "all",
  attack_type: "all",
  ioc_type: "all",
  prioritize: "recent",
});

const toPassTableProps = {
  columns: feedsTableColumns,
  tableEmptyNode: (
    <>
      <h4>No Data</h4>
      <small className="text-muted">Note: Try changing filter.</small>
    </>
  ),
};

// prioritizations where backend overrides "ordering" query param.
const OVERRIDING_PRIORITIZATIONS = ["likely_to_recur", "most_expected_hits"];

// extracted child component so useDataTable hooks are owned here.
// changing the `key` on this component forces a full unmount/remount.
function FeedsTable({ tableParams, onDataLoad, onSortChange }) {
  const location = useLocation();

  const [feedsData, tableNode] = useDataTable(
    {
      url: FEEDS_BASE_URI,
      params: tableParams,
    },
    toPassTableProps,
    (data) => data.results.iocs,
  );

  // Notify parent of data changes so it can display the count
  React.useEffect(() => {
    if (onDataLoad) {
      onDataLoad(feedsData);
    }
  }, [feedsData, onDataLoad]);

  // If sorting is applied while an overriding prioritization is active,
  // reset prioritization to recent while preserving the new ordering.
  React.useEffect(() => {
    const params = new URLSearchParams(location.search);
    if (
      params.has("ordering") &&
      OVERRIDING_PRIORITIZATIONS.includes(tableParams.prioritize) &&
      onSortChange
    ) {
      onSortChange();
    }
  }, [location.search, tableParams.prioritize, onSortChange]);

  return tableNode;
}

export default function Feeds() {
  const { filters, applyFilters, resetFilters, hasOrdering } =
    useTableFilters(DEFAULT_VALUES);
  const [feedsData, setFeedsData] = React.useState(null);
  const rawDataUrl = `${FEEDS_BASE_URI}/${filters.feed_type}/${filters.attack_type}/${filters.prioritize}.json?ioc_type=${filters.ioc_type}`;
  const isDefault = Object.entries(DEFAULT_VALUES).every(
    ([key, value]) => filters[key] === value,
  );

  // API to extract general honeypot
  const [honeypots, Loader] = useAxiosComponentLoader({
    url: `${HONEYPOT_URI}?only_active=true`,
    headers: { "Content-Type": "application/json" },
  });

  const honeypotFeedsType = React.useMemo(
    () =>
      honeypots.map((honeypot) => ({
        label: honeypot,
        value: honeypot.toLowerCase(),
      })),
    [honeypots],
  );

  const handleSortChange = React.useCallback(() => {
    applyFilters({ ...filters, prioritize: DEFAULT_VALUES.prioritize });
  }, [applyFilters, filters]);

  return (
    <Container>
      <div className="d-flex justify-content-between">
        <h1>
          Feeds&nbsp;
          <small className="text-muted">{feedsData?.count} total</small>
        </h1>
        <Button
          className="mb-3 mt-auto"
          color="primary"
          outline
          href={FEEDS_LICENSE}
          target="_blank"
          rel="noopener noreferrer"
        >
          <TbLicense />
          &nbsp;Feeds license
        </Button>
      </div>
      <ContentSection>
        <Row className="mb-4 mt-2 justify-content-between">
          <Col sm={12} md={9}>
            {/* Form */}
            <Loader
              render={() => (
                <Formik
                  initialValues={filters}
                  enableReinitialize
                  onSubmit={(values) =>
                    applyFilters(
                      values,
                      OVERRIDING_PRIORITIZATIONS.includes(values.prioritize)
                        ? ["ordering"]
                        : [],
                    )
                  }
                >
                  {(formik) => {
                    return (
                      <Form>
                        <FormGroup row className="align-items-end">
                          <Col sm={12} md>
                            <Label
                              className="form-control-label"
                              htmlFor="Feeds__feeds_type"
                            >
                              Feed type:
                            </Label>
                            <MultiSelectDropdown
                              id="Feeds__feeds_type"
                              options={honeypotFeedsType}
                              value={
                                formik.values.feed_type &&
                                formik.values.feed_type !== "all"
                                  ? formik.values.feed_type
                                      .split(",")
                                      .map((v) =>
                                        honeypotFeedsType.find(
                                          (o) => o.value === v,
                                        ),
                                      )
                                      .filter(Boolean)
                                  : []
                              }
                              placeholder="All"
                              onChange={(selected) => {
                                const newFeedsType =
                                  selected.length > 0
                                    ? selected.map((o) => o.value).join(",")
                                    : "all";
                                formik.setFieldValue("feed_type", newFeedsType);
                                applyFilters({
                                  ...formik.values,
                                  feed_type: newFeedsType,
                                });
                              }}
                            />
                          </Col>
                          <Col sm={12} md>
                            <Label
                              className="form-control-label"
                              htmlFor="Feeds__attack_type"
                            >
                              Attack type:
                            </Label>
                            <Select
                              id="Feeds__attack_type"
                              name="attack_type"
                              value={formik.values.attack_type}
                              choices={attackTypeChoices}
                              onChange={async (e) => {
                                await formik.setFieldValue(
                                  "attack_type",
                                  e.target.value,
                                  true,
                                );
                                await formik.setFieldTouched(
                                  "attack_type",
                                  true,
                                  false,
                                );
                                await formik.submitForm();
                              }}
                            />
                          </Col>
                          <Col sm={12} md>
                            <Label
                              className="form-control-label"
                              htmlFor="Feeds__ioc_type"
                            >
                              IOC type:
                            </Label>
                            <Select
                              id="Feeds__ioc_type"
                              name="ioc_type"
                              value={formik.values.ioc_type}
                              choices={iocTypeChoices}
                              onChange={async (e) => {
                                await formik.setFieldValue(
                                  "ioc_type",
                                  e.target.value,
                                  true,
                                );
                                await formik.setFieldTouched(
                                  "ioc_type",
                                  true,
                                  false,
                                );
                                await formik.submitForm();
                              }}
                            />
                          </Col>
                          <Col sm={12} md>
                            <Label
                              className="form-control-label"
                              htmlFor="Feeds__prioritize"
                            >
                              Prioritize:
                            </Label>
                            <Select
                              id="Feeds__prioritize"
                              name="prioritize"
                              value={formik.values.prioritize}
                              choices={prioritizationChoices}
                              onChange={async (e) => {
                                await formik.setFieldValue(
                                  "prioritize",
                                  e.target.value,
                                  true,
                                );
                                await formik.setFieldTouched(
                                  "prioritize",
                                  true,
                                  false,
                                );
                                await formik.submitForm();
                              }}
                            />
                          </Col>
                          <Col sm={12} md="auto">
                            <Button
                              color="primary"
                              outline
                              disabled={isDefault && !hasOrdering}
                              title="Reset filters"
                              aria-label="Reset filters"
                              onClick={() => {
                                formik.resetForm({
                                  values: DEFAULT_VALUES,
                                });
                                resetFilters();
                              }}
                            >
                              <MdFilterAltOff />
                            </Button>
                          </Col>
                        </FormGroup>
                      </Form>
                    );
                  }}
                </Formik>
              )}
            />
          </Col>
          <Col sm={12} md="auto" className="d-flex align-items-end pb-3">
            <Button
              color="primary"
              outline
              href={rawDataUrl}
              target="_blank"
              rel="noopener noreferrer"
            >
              <VscJson />
              &nbsp;Raw data
            </Button>
          </Col>
        </Row>
        {/*Table*/}
        <FeedsTable
          key={JSON.stringify(filters)}
          tableParams={filters}
          onDataLoad={setFeedsData}
          onSortChange={handleSortChange}
        />
      </ContentSection>
    </Container>
  );
}
