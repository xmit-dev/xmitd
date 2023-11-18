import { Header } from "./header.tsx";
import { State } from "./app.tsx";
import { getCurrentUrl, route } from "preact-router";

export function Admin({
  state,
  path,
  sendUpdate,
}: {
  state: State;
  path: string;
  sendUpdate: (key: string, value: any) => void;
}) {
  const session = state.kv.get("session");
  if (
    (session === undefined || session.get(1) === undefined) &&
    getCurrentUrl() !== "/"
  ) {
    route("/");
    return <></>;
  }

  return (
    <div class="with-header">
      <Header state={state} sendUpdate={sendUpdate} />
      {path}
    </div>
  );
}
