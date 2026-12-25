import { cleanup, configure } from "@solidjs/testing-library";
import { afterAll, afterEach, beforeAll } from "vitest";
import { resetMockDb } from "../../api/mock/db";
import { resetLayoutStoreForTest } from "../../grid/layoutStore";
import { server } from "../../api/mock/node";
import { forgetSentNames } from "../../ipam/prefix/sentNames";
import { forgetHosts } from "../../ipam/resolve";
import { lazyPartsSettled } from "../../shell/lazyParts";

/** How long a wait (`waitFor`, `findBy...`) may take before it fails with its last state. */
export const WAIT_LIMIT_MS = 30_000;
configure({ asyncUtilTimeout: WAIT_LIMIT_MS });

// Every test file talks to the mock API (src/api/mock). A request no handler answers is an
// error, so a test never reaches a real network by accident. (msw 3 names the option
// `onUnhandledFrame`; it was `onUnhandledRequest` before.)
beforeAll(() => {
  server.listen({ onUnhandledFrame: "error" });
});

afterEach(async () => {
  cleanup();
  // A test that mounted the whole application may end while the shell's lazy parts still load;
  // they must be in before the environment is torn down.
  await lazyPartsSettled();
  server.resetHandlers();
  resetMockDb();
  // Saved table layouts and their pending writes belong to the test that made them.
  resetLayoutStoreForTest();
  // Cached hosts belong to the mock state of the test that read them.
  forgetHosts();
  // So do the names that it sent.
  forgetSentNames();
});

afterAll(() => {
  server.close();
});
