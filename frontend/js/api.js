// Calls to the NOXGUARD API. The token lives only in this browser tab.
export const session = {
  get token() { return sessionStorage.getItem("token"); },
  get role() { return sessionStorage.getItem("role"); },
  start(token, role) { sessionStorage.setItem("token", token); sessionStorage.setItem("role", role); },
  end() { sessionStorage.clear(); },
};

export async function api(path, { method = "GET", body } = {}) {
  const headers = {};
  if (session.token) headers.Authorization = `Bearer ${session.token}`;
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const response = await fetch(`/api/v1${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await response.json().catch(() => null);
  if (response.status === 401 && path !== "/auth/login") {
    session.end();
    location.reload();
  }
  if (!response.ok) {
    const detail = data?.detail;
    throw new Error(typeof detail === "string" ? detail : `Request failed (${response.status})`);
  }
  return data;
}
