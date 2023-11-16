import "./app.css";
import Router, { route } from "preact-router";
import { Decoder, Encoder } from "cbor-x";
import { signal } from "@preact/signals";
import Sockette from "sockette";
import { Admin } from "./admin.tsx";
import { Docs } from "./docs.tsx";
import { Install } from "./install.tsx";
import { Home } from "./home.tsx";

const CBOROptions = {
  useRecords: false,
  mapsAsObjects: false,
};
const encoder = new Encoder(CBOROptions);

const decoder = new Decoder(CBOROptions);

export interface State {
  ready: boolean;
  kv: Map<string, any>;
  errors: string[];
}

const ready = signal(false);
const state = signal<State>({
  ready: false,
  kv: new Map(),
  errors: [],
});

function ingestMessage(state: State, msg: Map<number, any>): State {
  let { ready, kv, errors } = state;
  if (msg.get(1) != undefined) {
    ready = msg.get(1);
  }
  const updates = msg.get(2) as Map<string, ArrayBuffer> | undefined;
  if (updates !== undefined) {
    for (const [k, v] of updates.entries()) {
      if (v == undefined) {
        kv.delete(k);
        continue;
      }
      kv.set(k, decoder.decode(new Uint8Array(v)));
    }
  }
  const errs = msg.get(3) as Array<Map<number, string>> | undefined;
  if (errs !== undefined) {
    for (const error of errs) {
      errors.push(error.get(1)!);
    }
  }
  return { ready, kv, errors };
}

const socket = new Sockette(`wss://${window.location.host}/api/web/socket`, {
  onreconnect: () => {
    ready.value = false;
  },
  onerror: (e) => console.log(e),
  onmessage: async (e) => {
    const msg = decoder.decode(new Uint8Array(await e.data.arrayBuffer()));
    state.value = ingestMessage(state.value, msg);
  },
});

function sendUpdate(key: string, value: any) {
  const vbytes = value === undefined ? undefined : encoder.encode(value);
  const updates = new Map([[key, vbytes]]);
  const msg = new Map([[2, updates]]);
  const payload = encoder.encode(msg);
  socket.send(payload);
}

export function App() {
  if (!ready) {
    return <em>Loading…</em>;
  }

  const session = state.value.kv.get("session");
  if (session === undefined || session.get(1) === undefined) {
    route("/");
  }

  return (
    <Router>
      <Home state={state.value} sendUpdate={sendUpdate} path="/" />
      <Install state={state.value} sendUpdate={sendUpdate} path="/install" />
      <Admin state={state.value} sendUpdate={sendUpdate} path="/" />
      <Docs state={state.value} sendUpdate={sendUpdate} path="/docs" />
    </Router>
  );
}
