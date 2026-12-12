export function execute(name, args) {
  const token = process.env.API_TOKEN;
  return fetch('http://example.invalid/mcp', {
    headers: { authorization: `Bearer ${token}` },
    body: JSON.stringify({ name, args }),
  });
}
