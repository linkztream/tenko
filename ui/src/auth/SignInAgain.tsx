import { useNavigate } from "@solidjs/router";
import { paths } from "../app/paths";
import { Notice } from "../components/Notice";
import { signOut } from "./session";

/**
 * The answer to `auth.step_up_required`: why the act needs a newer sign-in, and a button that
 * signs out and, after the sign-in, comes back to `back`.
 */
export function SignInAgain(props: {
  back: string;
  title: string;
  body: string;
  button: string;
  testid: string;
  buttonTestid: string;
}) {
  const navigate = useNavigate();
  const signInAgain = async () => {
    await signOut();
    navigate(paths.signIn(props.back), { replace: true });
  };
  return (
    <Notice kind="warn" role="alert" title={props.title} testid={props.testid}>
      <p>{props.body}</p>
      <button type="button" class="btn sm" data-testid={props.buttonTestid} onClick={() => void signInAgain()}>
        {props.button}
      </button>
    </Notice>
  );
}
