// The mock API for tests: the same handlers as the browser, without latency.
// `src/app/testing/setup.ts` starts it for every test file.
import { http } from "msw";
import { setupServer } from "msw/node";
import { handlers } from "./handlers";

export const server = setupServer(...handlers);

/**
 * Holds the requests that `when` accepts (default: every request; with `once` the first of them)
 * until `release`. Then the mock answers them, or `answer` does. `held` counts those that came.
 */
export function hold(
  method: "get" | "post" | "patch",
  path: string,
  options: { once?: boolean; when?: (url: URL) => boolean; answer?: () => Response } = {},
): { release: () => void; held: () => number } {
  let release = (): void => undefined;
  const gate = new Promise<void>((open) => (release = open));
  let count = 0;
  server.use(
    http[method](path, async ({ request }) => {
      if ((options.once && count > 0) || !(options.when?.(new URL(request.url)) ?? true)) return undefined;
      count += 1;
      await gate;
      return options.answer?.();
    }),
  );
  return { release: () => release(), held: () => count };
}
