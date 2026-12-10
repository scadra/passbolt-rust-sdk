// Compiled with `tsc --strict --noEmit` against the installed package: the declarations hold
// the types of the objects the session takes and returns. Never run.
import {
  PassboltSession,
  generatePassphrase,
  generatePassword,
  generatePinCode,
  generateSecret,
  isPassboltError,
  secretEntropy,
  secretStrength,
} from "@switch-case/passbolt-sdk";
import type {
  DeleteBlockers,
  FetchFunction,
  Folder,
  FolderTreeNode,
  Group,
  LoginOptions,
  NewResource,
  PassboltErrorCode,
  PasskeyAuthentication,
  PasskeyCreationOptions,
  PasskeyRegistration,
  PasskeyRequestOptions,
  PasskeySettings,
  PasskeyVerificationPreference,
  PasswordPolicies,
  Resource,
  ResourceChanges,
  ResourceView,
  User,
} from "@switch-case/passbolt-sdk";

export async function typedSession(serverUrl: string, privateKey: string, passphrase: string) {
  const options: LoginOptions = { csrfTokenProvider: async () => "token", totpCode: "123456" };
  const session: PassboltSession = await PassboltSession.login(serverUrl, privateKey, passphrase, options);
  await PassboltSession.login(serverUrl, privateKey, passphrase);
  const fetch: FetchFunction = async (url, init) => ({
    status: url.startsWith("https://") && init.method === "GET" ? 200 : 201,
    headers: new Map([["content-type", "application/json"]]),
    arrayBuffer: async () => new ArrayBuffer(0),
  });
  await PassboltSession.login(serverUrl, privateKey, passphrase, { fetch });
  await PassboltSession.fetchServerKey(serverUrl, { fetch });

  const views: ResourceView[] = await session.listResourceViews({ search: "github", withSecrets: true });
  await session.listResourceViews();
  const names: string[] = views.map((view) => view.name);
  const password: string | null | undefined = views[0]?.password;
  await session.listResources({ favoritesOnly: true });

  const newResource: NewResource = { name: "GitHub", username: "ada", uris: ["https://github.com"] };
  const created: Resource = await session.createResource(newResource);
  const changes: ResourceChanges = { password: "new", expired: null };
  await session.updateResource(created.id, changes);

  const folder: Folder = await session.createFolder("Ops");
  await session.shareResource(created.id, { userIds: [session.userId], permissionType: 7 });
  await session.shareFolder(folder.id, { groupIds: [], permissionType: -1, withContent: true });
  const tree: FolderTreeNode[] = await session.getFolderTree();
  const me: User = await session.getMe();
  const betty: User = await session.createUser({ username: "betty@passbolt.test", firstName: "Betty", lastName: "Test" });
  await session.updateUser(betty.id, { role: "admin" });
  const group: Group = await session.createGroup({ name: "Ops", managerIds: [me.id] });
  await session.updateGroup(group.id, { addMemberIds: [betty.id] });
  const blockers: DeleteBlockers = await session.userDeleteBlockers(me.id);
  const breaches: number = await session.checkPasswordPwned("hunter2");

  const origin = "https://login.example.com";
  const creationOptions: PasskeyCreationOptions = {
    rp: { id: "example.com", name: "Example" },
    user: { id: "AQID", name: "ada@example.com", displayName: "Ada" },
    challenge: "AQID",
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    extensions: { credProps: true, prf: { eval: { first: "AQ" } } },
  };
  const requestOptions: PasskeyRequestOptions = { challenge: "AQID", rpId: "example.com" };
  const passkeysAvailable: boolean = await session.passkeysAvailable();
  const passkeySettings: PasskeySettings = await session.passkeySettings();
  const preference: PasskeyVerificationPreference | null = await session.passkeyVerificationPreference();
  await session.setPasskeyVerificationPreference("non_strict");
  const registration: PasskeyRegistration = await session.registerPasskey(origin, creationOptions, true, "Example");
  const passkeys: ResourceView[] = await session.findPasskeysForRequest(origin, requestOptions);
  const authentication: PasskeyAuthentication = await session.authenticateWithPasskey(
    origin,
    requestOptions,
    false,
    passkeys[0]?.id,
  );
  const signature: string = authentication.response.response.signature;

  const policies: PasswordPolicies = await session.getPasswordPolicies();
  const secret: string = generateSecret(policies);
  generatePassword({ length: 24, mask_emoji: true });
  generatePassword();
  generatePassphrase({ words: 6, word_case: "camelcase" });
  const pin: string = generatePinCode(6);
  const bits: number = secretEntropy(secret);
  const strong: boolean = secretStrength(secret) === "very-strong";

  let code: PassboltErrorCode | undefined;
  try {
    await session.getResource("missing");
  } catch (error) {
    if (isPassboltError(error)) code = error.code;
  }
  session.free();
  return {
    names,
    password,
    tree,
    breaches,
    code,
    blockers: blockers.groups_to_delete,
    pin,
    bits,
    strong,
    passkeys: [passkeysAvailable, passkeySettings, preference, registration.resourceId, signature],
  };
}
