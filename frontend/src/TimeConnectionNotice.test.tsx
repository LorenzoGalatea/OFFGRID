import { fireEvent, render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import TimeConnectionNotice from "./TimeConnectionNotice";
it("shows a focused popup once per outage and leaves a persistent notice after acknowledgement",()=>{
  const view=render(<TimeConnectionNotice required/>);
  expect(screen.getByRole("alertdialog")).toHaveFocus();
  expect(screen.getByRole("alertdialog")).toHaveTextContent("Wi-Fi or network settings");
  fireEvent.keyDown(screen.getByRole("alertdialog"),{key:"Tab"});
  expect(screen.getByRole("button",{name:"Got it"})).toHaveFocus();
  fireEvent.click(screen.getByRole("button",{name:"Got it"}));
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(screen.getByRole("status")).toHaveTextContent("Evening Break restricts");
  view.rerender(<TimeConnectionNotice required={false}/>);
  expect(screen.queryByRole("status")).not.toBeInTheDocument();
  view.rerender(<TimeConnectionNotice required/>);
  expect(screen.getByRole("alertdialog")).toBeInTheDocument();
});
it("allows Escape to acknowledge without changing the restriction notice",()=>{
  render(<TimeConnectionNotice required/>);
  fireEvent.keyDown(screen.getByRole("alertdialog"),{key:"Escape"});
  expect(screen.queryByRole("alertdialog")).not.toBeInTheDocument();
  expect(screen.getByRole("status")).toBeInTheDocument();
});
