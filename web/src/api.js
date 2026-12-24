// Every request from the screens to the Python server goes through here.
async function answer(path, response) {
  if (response.ok) return response.json();
  let message = `${response.status} ${response.statusText}`;
  try {
    const body = await response.json();          // FastAPI puts its error text in "detail"
    if (body.detail) message = typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail);
  } catch { /* not JSON: keep the status line */ }
  throw new Error(message);
}

export async function getJSON(path) {
  return answer(path, await fetch(path));
}

export async function postJSON(path, data) {
  return answer(path, await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  }));
}
