// The dialog that confirms a held clock, in a browser five hours behind UTC: the node's time in UTC
// and in the zone of the browser, each in its place, and what to compare them with.
import { render, screen, waitFor } from "@solidjs/testing-library";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api } from "../api/client";
import { setLocale } from "../i18n";
import { ClockConfirm } from "./ClockConfirm";

beforeEach(() => {
  const Formatter = Intl.DateTimeFormat;
  class BehindUtc extends Formatter {
    constructor(locale?: string, options?: Intl.DateTimeFormatOptions) {
      super(locale, { timeZone: "Etc/GMT+5", ...options });
    }
  }
  vi.stubGlobal("Intl", Object.create(Intl, { DateTimeFormat: { value: BehindUtc } }));
  vi.spyOn(api, "get").mockResolvedValue({ host: { sampled_at: "2023-11-15T00:14:21Z" } });
});

afterEach(async () => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  await setLocale("en");
});

/** The dialog says `text` once it has read the node's time. */
async function says(text: string) {
  render(() => <ClockConfirm node="n1" nodeId="7" onClose={() => {}} />);
  const dialog = screen.getByTestId("dialog-clock-confirm");
  // The Intl of a language may put a narrow space where a person reads a space.
  await waitFor(() => expect(dialog.querySelector("p")?.textContent?.replace(/\s/g, " ")).toBe(text));
}

describe("the dialog that confirms a clock", () => {
  it("asks for the host's time first, by a clock that does not get its time from the host", async () => {
    await says(
      "Check the host's time first. Compare the time below with a clock that does not get its time from this host, such as your phone. If they differ by more than a minute, do not confirm: set the host's time right first. The finding does not show whether the clock is right. The node's clock read Nov 15, 2023, 12:14:21 AM UTC, which is Nov 14, 2023, 7:14:21 PM GMT-5 in your time zone. When you confirm, Tenko trusts this clock again. What has expired by this clock is then removed.",
    );
  });

  it("says the same in Swedish", async () => {
    await setLocale("sv");
    await says(
      "Kontrollera värdens tid först. Jämför tiden nedan med en klocka som inte får sin tid från den här värden, till exempel din telefon. Om de skiljer sig mer än en minut, bekräfta inte: ställ värdens tid rätt först. Varningen visar inte om klockan går rätt. Nodens klocka visade 15 nov. 2023 00:14:21 UTC, alltså 14 nov. 2023 19:14:21 GMT−5 i din tidszon. När du bekräftar litar Tenko på den här klockan igen. Det som har gått ut enligt den tas då bort.",
    );
  });
});
