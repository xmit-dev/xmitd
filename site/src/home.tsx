import { State } from "./app.tsx";
import { route } from "preact-router";
import { enroll, signin } from "./webauthn.tsx";

export function Home({
  state,
  sendUpdate,
}: {
  state: State;
  sendUpdate: (key: string, value: any) => void;
  path: string;
}) {
  const session = state.kv.get("session");
  if (session !== undefined && session.get(1) !== undefined) {
    route("/admin");
    return <></>;
  }

  return (
    <div class="home">
      <h1>🛰 xmit — launch fast</h1>
      <p>
        <button onClick={() => enroll(sendUpdate)}>🤗 first time</button>
        <button onClick={() => signin(sendUpdate)}>🧐 returning</button>
        <br />
        <button onClick={() => route("/docs")}>📚 docs</button>
      </p>
    </div>
  );
}
