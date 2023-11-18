const userName = "anonymous";
const userID = new TextEncoder().encode(userName);

export async function enroll(sendUpdate: (key: string, value: any) => void) {
  const creds = (await navigator.credentials.create({
    publicKey: {
      challenge: new Uint8Array(),
      rp: {
        name: window.location.hostname,
        id: window.location.hostname,
      },
      user: {
        id: userID,
        name: userName,
        displayName: userName,
      },
      pubKeyCredParams: [
        { alg: -7, type: "public-key" },
        { alg: -257, type: "public-key" },
      ],
      authenticatorSelection: {
        requireResidentKey: true,
      },
    },
  })) as PublicKeyCredential | null;
  if (creds === null) {
    window.alert("could not create credentials");
    return;
  }
  const id = creds.id;
  const response = creds.response as AuthenticatorAttestationResponse;
  const attestationObject = response.attestationObject;
  sendUpdate(
    "enroll",
    new Map<number, any>([
      [1, id],
      [2, attestationObject],
    ]),
  );
}

export async function signin(sendUpdate: (key: string, value: any) => void) {
  const challengeResp = await fetch("/api/web/authn/challenge");
  if (challengeResp.status != 200) {
    window.alert(`Could not get challenge: ${challengeResp.statusText}`);
    return;
  }
  const challenge = await challengeResp.text();
  console.log("Challenge", challenge);
  const creds = (await navigator.credentials.get({
    publicKey: {
      rpId: window.location.hostname,
      challenge: Uint8Array.from(challenge, (c) => c.charCodeAt(0)),
    },
  })) as PublicKeyCredential | null;
  if (creds == null) {
    window.alert("Could not get credentials");
    return;
  }
  const id = creds.id;
  const response = creds.response as AuthenticatorAssertionResponse;
  const clientDataJSON = response.clientDataJSON;
  const authenticatorData = response.authenticatorData;
  const signature = response.signature;
  sendUpdate(
    "signin",
    new Map<number, any>([
      [1, id],
      [2, clientDataJSON],
      [3, authenticatorData],
      [4, signature],
    ]),
  );
}
