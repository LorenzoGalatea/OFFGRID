import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import DelayInput from "./DelayInput";
import { delayFromParts } from "./api";

describe("unlock delay", () => {
  it("accepts one day and rejects zero, fractions and values over 24 hours", () => {
    expect(delayFromParts(24, 0)).toBe(1440);
    expect(delayFromParts(0, 1)).toBe(1);
    expect(delayFromParts(0, 0)).toBeNull();
    expect(delayFromParts(24, 1)).toBeNull();
    expect(delayFromParts(1.5, 0)).toBeNull();
    expect(delayFromParts(0, 60)).toBeNull();
  });
  it("keeps invalid input visible and prevents saving", () => {
    const change = vi.fn();
    render(<DelayInput value={1440} onChange={change} />);
    fireEvent.change(screen.getByRole("spinbutton", { name: "minutes" }), {
      target: { value: "1" },
    });
    expect(change).toHaveBeenLastCalledWith(null);
    expect(
      screen.getByText("Choose a duration between 1 minute and 24 hours."),
    ).toBeInTheDocument();
    expect(screen.getByRole("spinbutton", { name: "minutes" })).toHaveValue(1);
    fireEvent.change(screen.getByRole("spinbutton", { name: "hours" }), {
      target: { value: "23" },
    });
    expect(change).toHaveBeenLastCalledWith(1381);
  });
  it("updates inputs when the saved service value changes", () => {
    const { rerender } = render(<DelayInput value={60} onChange={() => {}} />);
    rerender(<DelayInput value={125} onChange={() => {}} />);
    expect(screen.getByRole("spinbutton", { name: "hours" })).toHaveValue(2);
    expect(screen.getByRole("spinbutton", { name: "minutes" })).toHaveValue(5);
  });

});
