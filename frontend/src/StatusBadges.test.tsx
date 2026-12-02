import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ModuleStatusBadge, SeverityBadge, LabelBadge } from "./components/StatusBadges";

describe("StatusBadges", () => {
  it("renders operational module status and severity badges", () => {
    render(
      <div>
        <ModuleStatusBadge status="REAL IMPLEMENTATION" />
        <SeverityBadge severity="CRITICAL" />
        <LabelBadge label="PORT_SCAN" />
      </div>
    );
    expect(screen.getByText("REAL IMPLEMENTATION")).toBeTruthy();
    expect(screen.getByText("CRITICAL")).toBeTruthy();
    expect(screen.getByText("PORT_SCAN")).toBeTruthy();
  });
});
