import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { App } from "./App";

afterEach(cleanup);

describe("App", () => {
  it("shows the console placeholder as a card with its title", () => {
    render(<App />);

    const title = screen.getByRole("heading", { name: "envelope-vault" });
    expect(title.closest("[data-slot='card']")).not.toBeNull();
  });

  it("offers the sign-in action as a button", () => {
    render(<App />);

    const button = screen.getByRole("button", { name: "Entrar" });
    expect(button.getAttribute("data-slot")).toBe("button");
  });
});
