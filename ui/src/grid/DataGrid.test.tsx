import { fireEvent, render, screen, within } from "@solidjs/testing-library";
import { createMemo, createSignal } from "solid-js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { axeViolations } from "../app/testing/axe";
import { scrollGridTo } from "../audit/testkit";
import { resetToasts } from "../auth/account/testkit";
import { Toasts } from "../components/toast";
import { selection as statusSelection } from "../shell/status";
import { createGridSelection, DataGrid } from "./DataGrid";
import { dragged } from "./dnd";
import { ROW_HEIGHT } from "./focus";
import { TextEditor } from "./TextEditor";
import type { Column, SortState } from "./types";

interface Row {
  id: string;
  ip: string;
  name: string;
  free?: boolean;
}

const columns: Column<Row>[] = [
  { id: "ip", header: () => "Address", sort: "ip", width: 140, render: (r) => r.ip, text: (r) => r.ip },
  { id: "name", header: () => "Name", sort: "name", render: (r) => r.name, text: (r) => r.name },
];

function rows(n: number): Row[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `r${i}`,
    ip: `192.0.2.${i % 256}`,
    name: `host-${i}.example.test`,
  }));
}

function table() {
  return screen.getByRole("grid", { name: "Addresses" });
}

function key(k: string, init: KeyboardEventInit = {}) {
  fireEvent.keyDown(table(), { key: k, ...init });
}

describe("DataGrid", () => {
  it("renders a header and rows with test hooks, and passes axe", async () => {
    render(() => <DataGrid id="t1" label="Addresses" columns={columns} rows={rows(3)} rowId={(r) => r.id} rowKey={(r) => r.ip} />);
    expect(screen.getByTestId("grid-t1")).toBeTruthy();
    const body = within(table()).getAllByTestId("row");
    expect(body).toHaveLength(3);
    expect(body[1]?.dataset.key).toBe("192.0.2.1");
    expect(within(body[1] as HTMLElement).getByText("host-1.example.test").closest("td")?.dataset.col).toBe("name");
    expect(screen.getByTestId("grid-foot").textContent).toContain("3 rows");
    expect(await axeViolations(screen.getByTestId("grid-t1"))).toEqual([]);
  });

  it("moves the cell focus with the keys and opens the focused row with Enter", () => {
    const open = vi.fn();
    render(() => <DataGrid id="t2" label="Addresses" columns={columns} rows={rows(5)} rowId={(r) => r.id} onOpen={open} />);
    fireEvent.focus(table());
    expect(table().getAttribute("aria-activedescendant")).toBe("t2-r0-c1");
    key("ArrowDown");
    key("j");
    key("ArrowRight");
    expect(table().getAttribute("aria-activedescendant")).toBe("t2-r2-c2");
    expect(document.getElementById("t2-r2-c2")?.classList.contains("focus")).toBe(true);
    key("Home", { ctrlKey: true });
    expect(table().getAttribute("aria-activedescendant")).toBe("t2-r0-c2");
    key("End", { ctrlKey: true });
    key("Enter");
    expect(open).toHaveBeenCalledWith(expect.objectContaining({ id: "r4" }));
  });

  it("selects with Space, extends with Shift, selects all with Ctrl+A and clears with Esc", () => {
    render(() => <DataGrid id="t3" label="Addresses" columns={columns} rows={rows(6)} rowId={(r) => r.id} />);
    fireEvent.focus(table());
    key(" ");
    key("ArrowDown", { shiftKey: true });
    key("ArrowDown", { shiftKey: true });
    const selected = () => within(table()).getAllByTestId("row").filter((r) => r.getAttribute("aria-selected") === "true");
    expect(selected().map((r) => r.dataset.id)).toEqual(["r0", "r1", "r2"]);
    expect(statusSelection()).toEqual({ selected: 3, total: 6 });
    key("a", { ctrlKey: true });
    expect(selected()).toHaveLength(6);
    expect(screen.getByTestId("grid-foot").textContent).toContain("6 selected");
    key("Escape");
    expect(selected()).toHaveLength(0);
    expect(statusSelection()).toBeNull();
  });

  it("toggles with the row check box and extends with Shift+click; free rows cannot be selected", () => {
    const data: Row[] = [...rows(2), { id: "gap", ip: "192.0.2.6", name: "", free: true }, ...rows(4).slice(2)];
    render(() => (
      <DataGrid
        id="t4"
        label="Addresses"
        columns={columns}
        rows={data}
        rowId={(r) => r.id}
        selectable={(r) => !r.free}
        fullRow={(r) => (r.free ? <span>free</span> : null)}
      />
    ));
    const boxes = screen.getAllByRole("checkbox", { name: /^Select 192/ });
    expect(boxes).toHaveLength(4);
    fireEvent.click(boxes[0] as HTMLElement);
    fireEvent.click(boxes[3] as HTMLElement, { shiftKey: true });
    const gap = within(table()).getAllByTestId("row").find((r) => r.dataset.id === "gap");
    expect(gap?.getAttribute("aria-selected")).toBeNull();
    expect(within(gap as HTMLElement).getByText("free").closest("td")?.colSpan).toBe(2);
    expect(within(table()).getAllByTestId("row").filter((r) => r.getAttribute("aria-selected") === "true")).toHaveLength(4);
  });

  it("asks for the next sort on a header click and on Enter in the header row", () => {
    const [sort, setSort] = createSignal<SortState | null>(null);
    let last: SortState | null = null;
    const onSort = (s: SortState | null) => {
      last = s;
      setSort(s);
    };
    render(() => <DataGrid id="t5" label="Addresses" columns={columns} rows={rows(2)} rowId={(r) => r.id} sort={sort()} onSort={onSort} />);
    fireEvent.click(screen.getByRole("button", { name: "Name" }));
    expect(last).toEqual({ field: "name", desc: false });
    expect(screen.getByRole("columnheader", { name: /Name/ }).getAttribute("aria-sort")).toBe("ascending");
    fireEvent.focus(table());
    key("ArrowUp");
    key("ArrowRight");
    key("Enter");
    expect(last).toEqual({ field: "name", desc: true });
  });

  it("shows the empty state only when loading is done", () => {
    const [loading, setLoading] = createSignal(true);
    render(() => (
      <DataGrid
        id="t6"
        label="Addresses"
        columns={columns}
        rows={[]}
        rowId={(r: Row) => r.id}
        loading={loading()}
        initial={loading()}
        empty={<p>No addresses yet</p>}
      />
    ));
    expect(screen.queryByText("No addresses yet")).toBeNull();
    setLoading(false);
    expect(screen.getByText("No addresses yet")).toBeTruthy();
  });

  // How fast the filter is, is a latency claim of the product: it belongs in a measurement on a
  // stated machine, not in the pass or fail of a unit test on a loaded one. This test keeps what
  // the grid does with 65,536 rows: it renders a window of them and shows the filtered rows.
  it("renders a window of 65,536 rows and filters them", () => {
    const all = rows(65_536);
    const [text, setText] = createSignal("");
    render(() => {
      const visible = createMemo(() => {
        const q = text();
        return q ? all.filter((r) => r.ip.endsWith(q) || r.name.includes(q)) : all;
      });
      return <DataGrid id="t7" label="Addresses" columns={columns} rows={visible()} rowId={(r) => r.id} />;
    });
    expect(within(table()).getAllByTestId("row").length).toBeLessThan(60);
    expect(screen.getByTestId("grid-foot").textContent).toContain("65,536 rows");
    setText(".255");
    expect(within(table()).getAllByTestId("row")[0]?.dataset.id).toBe("r255");
    expect(within(table()).getAllByTestId("row").length).toBeLessThan(60);
    expect(screen.getByTestId("grid-foot").textContent).toContain("256 rows");
  });

  it("counts in full in its footer, with a plus sign while more rows can load", () => {
    const [more, setMore] = createSignal(true);
    const [count, setCount] = createSignal<{ value: number; noun: string } | undefined>();
    render(() => <DataGrid id="t7b" label="Addresses" columns={columns} rows={rows(2046)} rowId={(r) => r.id} hasMore={more()} count={count()} />);
    const foot = () => screen.getByTestId("grid-count").textContent;
    expect(foot()).toBe("2,046+ rows More rows load as you scroll.");
    setMore(false);
    expect(foot()).toBe("2,046 rows");
    // What a list counts itself is written the same way.
    setCount({ value: 1046, noun: "hosts" });
    expect(foot()).toBe("1,046 hosts");
    setMore(true);
    expect(foot()).toBe("1,046+ hosts More rows load as you scroll.");
  });

  it("lifts the selected rows when one of them is dragged", () => {
    render(() => {
      const data = rows(4);
      const sel = createGridSelection(() => data, (r) => r.id);
      sel.set(["r1", "r2"]);
      return (
        <DataGrid
          id="t8"
          label="Addresses"
          columns={columns}
          rows={data}
          rowId={(r) => r.id}
          selection={sel}
          dragItems={(list) => list.map((r) => ({ kind: "address", id: r.id, label: r.name, ip: r.ip }))}
        />
      );
    });
    const row = within(table()).getAllByTestId("row")[2] as HTMLElement;
    expect(row.getAttribute("draggable")).toBe("true");
    fireEvent.dragStart(row);
    expect(dragged()?.map((d) => d.id)).toEqual(["r1", "r2"]);
    fireEvent.dragEnd(row);
    expect(dragged()).toBeNull();
  });

  it("opens the row menu with Shift+F10 and runs an action", async () => {
    const remove = vi.fn();
    render(() => (
      <DataGrid
        id="t9"
        label="Addresses"
        columns={columns}
        rows={rows(2)}
        rowId={(r) => r.id}
        rowActions={[{ id: "delete", label: () => "Delete", run: remove, danger: true }]}
      />
    ));
    fireEvent.focus(table());
    key("F10", { shiftKey: true });
    const menu = await screen.findByRole("menu");
    fireEvent.click(within(menu).getByRole("menuitem", { name: "Delete" }));
    expect(remove).toHaveBeenCalledWith(expect.objectContaining({ id: "r0" }));
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("an inline editor while the rows change", () => {
  const NEWER = "Newer rows are shown when the edit ends.";
  const cursor = () => table().getAttribute("aria-activedescendant");
  const editor = () => screen.queryByTestId("cell-editor") as HTMLInputElement | null;
  /** The field that has the focus: a cell that saves can keep its own field beside it. */
  const focused = () => document.activeElement as HTMLInputElement;
  const elsewhere = () => screen.getByTestId("elsewhere");
  const drawn = () => within(table()).getAllByTestId("row").map((r) => r.dataset.id);
  const foot = () => screen.getByTestId("grid-foot").textContent;

  beforeEach(resetToasts);
  afterEach(() => {
    vi.useRealTimers();
  });

  /** A grid of r0 to r3 whose editor saves when `save` is called; the cursor stands on the name of r1. */
  function editable(before?: ReadonlyMap<string, string>, start = rows(4), id = "t9") {
    const all = rows(start.length);
    const [list, setList] = createSignal(start);
    const [became, setBecame] = createSignal(before);
    const commit = vi.fn();
    const saves: { done: () => void; fail: (err: unknown) => void }[] = [];
    render(() => (
      <>
        <input data-testid="elsewhere" />
        <DataGrid
          id={id}
          label="Addresses"
          noSelection
          columns={columns}
          rows={list()}
          rowId={(r) => r.id}
          became={became()}
          editors={{
            name: (p) => (
              <TextEditor
                value={p.row.name}
                label="Name"
                hint="Enter saves."
                validate={(value) => (value === "bad" ? "Not a name." : null)}
                commit={(value) => {
                  commit(value);
                  return new Promise((done, fail) => saves.push({ done, fail }));
                }}
                close={p.close}
              />
            ),
          }}
        />
        <Toasts />
      </>
    ));
    table().focus();
    key("ArrowDown");
    key("ArrowRight");
    const show = (...ids: number[]) => setList(ids.map((i) => all[i] as Row));
    /** Lets what follows an answer happen: the end of the editor, and the focus after it. */
    const answered = async () => {
      for (let i = 0; i < 10; i += 1) await Promise.resolve();
    };
    return {
      show,
      setBecame,
      commit,
      save: () => {
        saves.shift()?.done();
        return answered();
      },
      refuse: () => {
        saves.shift()?.fail(new Error("refused"));
        return answered();
      },
    };
  }

  /** Presses a key where the focus is, as a person does. */
  const press = (k: string) => fireEvent.keyDown(document.activeElement as Element, { key: k });

  /** Types into the open editor, without Enter. */
  const write = (value: string) => fireEvent.input(editor() as HTMLInputElement, { target: { value } });

  /** Types into the open editor and presses Enter. */
  function type(value: string) {
    write(value);
    fireEvent.keyDown(editor() as HTMLInputElement, { key: "Enter" });
  }

  /** The name cell of the row drawn at a place, whatever row that is by now. */
  const at = (place: number) => within(table()).getAllByTestId("row")[place]?.querySelector('td[data-col="name"]') as HTMLElement;

  /** A click as the browser makes one: the mousedown takes the focus to the grid unless it is prevented. */
  function click(target: () => HTMLElement) {
    if (fireEvent.mouseDown(target())) table().focus();
    fireEvent.mouseUp(target());
    fireEvent.click(target());
  }

  it("Esc shows the newest rows at once, also right after the double-click that opened the editor", () => {
    const { show } = editable();
    click(() => at(1));
    fireEvent.mouseDown(at(1));
    fireEvent.dblClick(at(1));
    show(2, 3, 1);
    expect(drawn()).toEqual(["r0", "r1", "r2", "r3"]);
    press("Escape");
    expect(drawn()).toEqual(["r2", "r3", "r1"]);
  });

  it("Esc gives the grid the focus also in a browser that sends a blur to the field it takes away", async () => {
    editable();
    key("Enter");
    await Promise.resolve();
    const field = focused();
    const td = field.closest("td") as HTMLElement;
    // Chromium does this; the test environment removes a field without a word.
    const removed = vi.spyOn(td, "textContent", "set").mockImplementation(() => {
      field.blur();
      td.replaceChildren();
    });
    press("Escape");
    expect(removed).toHaveBeenCalledTimes(1);
    await Promise.resolve();
    expect(editor()).toBeNull();
    expect(document.activeElement).toBe(table());
  });

  it("a letter typed into a field that saves moves nothing", () => {
    editable();
    key("Enter");
    type("new.example.test");
    const field = focused();
    press("j");
    expect(document.activeElement).toBe(field);
    expect(cursor()).toBe("t9-r1-c1");
  });

  it("goes with its row", () => {
    const { show } = editable();
    key("Enter");
    show(2, 3, 1);
    expect(editor()?.value).toBe("host-1.example.test");
    expect(editor()?.closest("tr")?.dataset.id).toBe("r1");
  });

  describe.each<[string, number[], number]>([
    ["in another order", [2, 3, 1], 2],
    ["without its row", [0, 2, 3], 1],
  ])("rows that arrive %s", (_, newest, place) => {
    const ids = newest.map((i) => `r${i}`);

    /** Types a name into r1, with Enter or not, and lets the rows arrive. */
    function arrive(enter: boolean) {
      const grid = editable();
      key("Enter");
      const field = editor() as HTMLInputElement;
      (enter ? type : write)("new.example.test");
      expect(foot()).not.toContain(NEWER);
      grid.show(...newest);
      expect(drawn()).toEqual(["r0", "r1", "r2", "r3"]);
      expect(document.activeElement).toBe(field);
      expect(field.value).toBe("new.example.test");
      expect(foot()).toContain(NEWER);
      return grid;
    }

    /** The newest rows are drawn, and the keys work in the grid again. */
    function newestShown() {
      expect(editor()).toBeNull();
      expect(drawn()).toEqual(ids);
      expect(foot()).not.toContain(NEWER);
      expect(document.activeElement).toBe(table());
      expect(cursor()).toBe(`t9-r${place}-c1`);
      press("ArrowUp");
      expect(cursor()).toBe(`t9-r${place - 1}-c1`);
    }

    it("leave the rows, the text and the focus, and Esc shows them", async () => {
      arrive(false);
      press("Escape");
      await Promise.resolve();
      newestShown();
    });

    it("leave the rows, the text and the focus, and the answer shows them", async () => {
      const { save } = arrive(true);
      await save();
      newestShown();
    });
  });

  it("leaves the focus where the person went when its save ends and its row is gone", async () => {
    const { show, save } = editable();
    key("Enter");
    type("new.example.test");
    elsewhere().focus();
    show(0, 2, 3);
    await save();
    expect(editor()).toBeNull();
    expect(drawn()).toEqual(["r0", "r2", "r3"]);
    expect(document.activeElement).toBe(elsewhere());
  });

  it("does not close the editor of another row when its save ends late", async () => {
    const { save } = editable();
    key("Enter");
    type("new.example.test");
    press("ArrowDown");
    press("Enter");
    expect(focused().value).toBe("host-2.example.test");
    await save();
    expect(focused().value).toBe("host-2.example.test");
    expect(focused().closest("tr")?.dataset.id).toBe("r2");
  });

  it("moves the cursor to the row that a write made of its row, one step and once", () => {
    const { show, setBecame } = editable(new Map());
    setBecame(new Map([["r1", "r3"], ["r3", "r2"]]));
    show(0, 1, 2, 3);
    expect(cursor()).toBe("t9-r3-c1");
    key("ArrowUp");
    key("ArrowUp");
    show(0, 1, 2, 3);
    expect(cursor()).toBe("t9-r1-c1");
  });

  it("keeps the cursor in its place when a write exchanged two rows, for its row is the typed one there", () => {
    const { show, setBecame } = editable(new Map());
    setBecame(new Map([["r1", "r2"], ["r2", "r1"]]));
    show(0, 2, 1, 3);
    expect(cursor()).toBe("t9-r1-c1");
    show(2, 0, 1, 3);
    expect(cursor()).toBe("t9-r0-c1");
  });

  it("moves the cursor from the row that was edited, also when an earlier row went from under it", async () => {
    const { show, setBecame, save } = editable(new Map());
    show(0, 2, 3);
    key("Enter");
    type("new.example.test");
    setBecame(new Map([["r2", "r3"]]));
    show(0, 1, 3);
    await save();
    expect(cursor()).toBe("t9-r2-c1");
  });

  it("scrolls to the row the cursor moved to, once", () => {
    const all = rows(400);
    const [became, setBecame] = createSignal<ReadonlyMap<string, string>>(new Map());
    const [list, setList] = createSignal(all);
    render(() => <DataGrid id="t10" label="Addresses" noSelection columns={columns} rows={list()} rowId={(r) => r.id} became={became()} />);
    table().focus();
    key("ArrowDown");
    setBecame(new Map([["r1", "r399"]]));
    setList([...all]);
    expect(document.getElementById(cursor() ?? "")?.closest("tr")?.dataset.id).toBe("r399");
    // A person who scrolls away afterwards stays there when the rows are read again.
    scrollGridTo(screen.getByTestId("grid-t10"), 0);
    setList([...all]);
    expect(within(table()).getAllByTestId("row")[0]?.dataset.id).toBe("r0");
  });

  it("without a write to follow, the cursor stays on its row and does not scroll", () => {
    const { show } = editable();
    show(2, 3, 1);
    expect(cursor()).toBe("t9-r2-c1");
    show(2, 3);
    expect(cursor()).toBe("t9-r1-c1");
    // The cursor took the row on its number when its own went, and goes back when its own is drawn again.
    show(1, 2, 3);
    expect(cursor()).toBe("t9-r0-c1");
  });

  it.each<[string, number[][]]>([
    ["left other rows", [[2, 3]]],
    ["left no row", [[]]],
    ["was changed before it was cleared", [[2, 3], [], [0]]],
  ])("the cursor comes back to its row when a filter that %s is cleared, once", (_, filtered) => {
    const { show } = editable();
    for (const list of filtered) show(...list);
    show(0, 1, 2, 3);
    expect(cursor()).toBe("t9-r1-c1");
    key("ArrowDown");
    show(0, 2, 3);
    show(0, 1, 2, 3);
    expect(cursor()).toBe("t9-r2-c1");
  });

  it("the cursor stays where the person moved it while its first row was filtered away", () => {
    const { show } = editable();
    show(2, 3);
    key("ArrowDown");
    show(0, 1, 2, 3);
    expect(cursor()).toBe("t9-r3-c1");
  });

  it("the cursor comes back to what a write made of its row while that was filtered away", () => {
    const { show, setBecame } = editable(new Map());
    show(0);
    setBecame(new Map([["r1", "r3"]]));
    show(0, 2);
    show(0, 2, 3);
    expect(cursor()).toBe("t9-r2-c1");
  });

  it("a grid that gets the focus has its cursor on a record, and on the next one when that goes", () => {
    const all = rows(4);
    const [list, setList] = createSignal(all.slice(0, 3));
    render(() => <DataGrid id="t11" label="Addresses" noSelection columns={columns} rows={list()} rowId={(r) => r.id} />);
    table().focus();
    expect(cursor()).toBe("t11-r0-c0");
    const show = (...ids: number[]) => setList(ids.map((i) => all[i] as Row));
    show(3, 0, 1, 2);
    expect(cursor()).toBe("t11-r1-c0");
    show(3, 1, 2);
    expect(cursor()).toBe("t11-r1-c0");
    show(0, 3, 1, 2);
    expect(cursor()).toBe("t11-r0-c0");
  });

  it("a grid that has the focus before its first rows come keeps its cursor on the first of them", () => {
    const all = rows(3);
    const [list, setList] = createSignal<Row[]>([]);
    render(() => <DataGrid id="t12" label="Addresses" noSelection columns={columns} rows={list()} rowId={(r) => r.id} />);
    table().focus();
    setList(all.slice(0, 2));
    expect(cursor()).toBe("t12-r0-c0");
    setList([2, 0, 1].map((i) => all[i] as Row));
    expect(cursor()).toBe("t12-r1-c0");
  });

  describe("and a mouse", () => {
    it.each([
      ["without a message", "new.example.test", false],
      ["with a message of the check", "bad", true],
      ["with a message of a refusal", "new.example.test", true],
    ])("a click elsewhere ends the editor, %s", async (_, value, enter) => {
      const { refuse } = editable();
      key("Enter");
      (enter ? type : write)(value);
      await refuse();
      expect(within(table()).queryAllByRole("alert")).toHaveLength(enter ? 1 : 0);
      fireEvent.mouseDown(elsewhere());
      elsewhere().focus();
      expect(editor()).toBeNull();
      expect(document.activeElement).toBe(elsewhere());
    });

    it("closing the message of a refusal keeps the editor, its text and the focus", async () => {
      const { refuse } = editable();
      key("Enter");
      type("new.example.test");
      const field = focused();
      await refuse();
      const close = within(screen.getByTestId("toast")).getByRole("button", { name: "Dismiss" });
      // The press gives the button the focus unless it is prevented.
      if (fireEvent.mouseDown(close)) close.focus();
      fireEvent.click(close);
      expect(screen.queryByTestId("toast")).toBeNull();
      expect(editor()).toBe(field);
      expect([field.value, document.activeElement === field]).toEqual(["new.example.test", true]);
    });

    // A browser runs what an event left to do before the next event. It takes the focus from the field first, and
    // gives it to what was pressed after the blur.
    it("an editor that a click ends leaves the focus on its way", async () => {
      editable();
      key("Enter");
      await Promise.resolve();
      focused().blur();
      await Promise.resolve();
      expect(editor()).toBeNull();
      expect(document.activeElement).toBe(document.body);
    });

    it("a window that loses the focus leaves the editor open", () => {
      editable();
      key("Enter");
      const field = editor() as HTMLInputElement;
      write("new.example.test");
      // The field of a window in the background is still the active element of its document.
      fireEvent.blur(field);
      expect(editor()).toBe(field);
      expect(field.value).toBe("new.example.test");
    });

    it.each([
      ["while an editor is open", true],
      ["with no editor open", false],
    ])("a double-click opens the row it began on when rows arrive %s", (_, open) => {
      const { show } = editable();
      if (open) {
        key("Enter");
        show(0, 2, 3);
      }
      const target = () => at(2);
      click(target);
      if (!open) show(0, 2, 3);
      click(target);
      fireEvent.dblClick(target());
      expect(editor()?.value).toBe("host-2.example.test");
      expect(editor()?.closest("tr")?.dataset.id).toBe("r2");
    });

    it("rows that arrive after a mousedown show when 500 ms have passed", () => {
      vi.useFakeTimers();
      const { show } = editable();
      click(() => at(2));
      show(0, 2, 3);
      vi.advanceTimersByTime(490);
      expect(drawn()).toEqual(["r0", "r1", "r2", "r3"]);
      vi.advanceTimersByTime(20);
      expect(drawn()).toEqual(["r0", "r2", "r3"]);
    });

    it("a grid without editors shows them at once", () => {
      const all = rows(4);
      const [list, setList] = createSignal(all);
      render(() => <DataGrid id="t12" label="Addresses" noSelection columns={columns} rows={list()} rowId={(r) => r.id} />);
      click(() => at(2));
      setList(all.slice(1));
      expect(drawn()).toEqual(["r1", "r2", "r3"]);
    });
  });

  describe("and a list longer than the window", () => {
    const scroll = (row: number) => scrollGridTo(screen.getByTestId("grid-t13"), row * ROW_HEIGHT.compact);

    it("keeps its field, its text and the focus while the list scrolls far away and back", () => {
      editable(undefined, rows(400), "t13");
      key("Enter");
      const field = editor() as HTMLInputElement;
      write("new.example.test");
      for (const row of [300, 0]) {
        scroll(row);
        expect(drawn()).toContain(`r${row}`);
        expect(editor()).toBe(field);
        expect(document.activeElement).toBe(field);
        expect(field.value).toBe("new.example.test");
      }
    });

    it.each([
      ["", [0, 399]],
      [", also when another person added a row above", [398, 0, 399]],
    ])("the answer to its save leaves the list where the person scrolled it, with the cursor on the typed row%s", async (_, first) => {
      const { show, setBecame, save } = editable(new Map(), rows(400), "t13");
      const others = Array.from({ length: 396 }, (_, i) => i + 2);
      key("Enter");
      type("new.example.test");
      const wrap = scroll(300);
      const top = wrap.scrollTop;
      expect(top).toBeGreaterThan(0);
      // The write made r399 of r1, in its place.
      setBecame(new Map([["r1", "r399"]]));
      show(...first, ...others);
      await save();
      expect(editor()).toBeNull();
      expect([wrap.scrollTop, drawn().includes("r300")]).toEqual([top, true]);
      // The cursor goes with the typed row from now on.
      show(0, ...others, 399);
      scroll(397);
      expect(cursor()).toBe("t13-r397-c1");
    });

    it("loads one page at the end of the list while it is open, not all of them", () => {
      const [list, setList] = createSignal(rows(200));
      const loadMore = vi.fn(() => setList((now) => rows(now.length + 200)));
      render(() => (
        <DataGrid
          id="t13"
          label="Addresses"
          noSelection
          columns={columns}
          rows={list()}
          rowId={(r) => r.id}
          hasMore={list().length < 2000}
          onLoadMore={loadMore}
          editors={{ name: (p) => <TextEditor value={p.row.name} label="Name" commit={() => Promise.resolve()} close={p.close} /> }}
        />
      ));
      table().focus();
      key("ArrowRight");
      key("Enter");
      const field = editor();
      scroll(180);
      expect(loadMore).toHaveBeenCalledTimes(1);
      expect(editor()).toBe(field);
      expect(document.activeElement).toBe(field);
    });

    it("Enter with the cursor out of view shows its row and opens it, and Enter again closes it without a save", async () => {
      const { commit } = editable(undefined, rows(400), "t13");
      const wrap = scroll(300);
      expect(drawn()).not.toContain("r1");
      press("Enter");
      expect(focused().value).toBe("host-1.example.test");
      expect(focused().closest("tr")?.dataset.id).toBe("r1");
      expect(wrap.scrollTop).toBeLessThanOrEqual(ROW_HEIGHT.compact);
      press("Enter");
      await Promise.resolve();
      expect(editor()).toBeNull();
      expect(document.activeElement).toBe(table());
      expect(commit).not.toHaveBeenCalled();
    });

    it("a refusal of a field that is scrolled out of view stands in a toast, also after a click on another row", async () => {
      const { refuse } = editable(undefined, rows(400), "t13");
      key("Enter");
      type("new.example.test");
      scroll(300);
      await refuse();
      const refusal = () => {
        const toast = screen.getByTestId("toast");
        expect(toast.dataset.key).toBe("bad");
        for (const text of ["Name", "new.example.test", "Something unexpected happened. Try again."]) expect(toast.textContent).toContain(text);
      };
      refusal();
      click(() => at(20));
      expect(editor()).toBeNull();
      refusal();
    });
  });
});

it("a grid gets the focus when the row whose button had it is scrolled out of view, and leaves it where a person took it", async () => {
  const all = rows(400);
  render(() => (
    <>
      <input data-testid="elsewhere" />
      <DataGrid id="t15" label="Addresses" noSelection columns={columns} rows={all} rowId={(r) => r.id} rowActions={[{ id: "copy", label: () => "Copy", run: () => undefined }]} />
    </>
  ));
  const scroll = (row: number) => {
    scrollGridTo(screen.getByTestId("grid-t15"), row * ROW_HEIGHT.compact);
    return Promise.resolve();
  };
  within(table()).getAllByRole("button")[0]?.focus();
  await scroll(300);
  expect(document.activeElement).toBe(table());
  screen.getByTestId("elsewhere").focus();
  await scroll(0);
  expect(document.activeElement).toBe(screen.getByTestId("elsewhere"));
});

describe("a list whose read failed", () => {
  it("says so between the rows and the footer, outside the scroller, and a new try gives the grid the focus", () => {
    const retry = vi.fn();
    render(() => <DataGrid id="t14" label="Addresses" columns={columns} rows={rows(3)} rowId={(r) => r.id} error={new Error("unread")} onRetry={retry} />);
    const shell = screen.getByTestId("grid-t14");
    const button = within(shell).getByRole("button", { name: "Try again" });
    for (const el of [within(shell).getByTestId("error-notice"), button]) {
      expect(el.closest(".grid-wrap")).toBeNull();
      expect(table().compareDocumentPosition(el)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
      expect(screen.getByTestId("grid-foot").compareDocumentPosition(el)).toBe(Node.DOCUMENT_POSITION_PRECEDING);
    }
    button.focus();
    fireEvent.click(button);
    expect(retry).toHaveBeenCalledTimes(1);
    expect(document.activeElement).toBe(table());
  });
});
