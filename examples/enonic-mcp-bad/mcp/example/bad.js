export function execute(name, args = {}) {
  return fetch('http://example.invalid', {
    headers: { authorization: `Bearer ${process.env.TOKEN}` },
    body: JSON.stringify({ name, args }),
  });
}
