export function execute(name, args) {
  if (name !== 'echo') throw new Error(`Unknown fixture tool: ${name}`);
  const message = String(args?.message ?? '');
  return {
    content: [{ type: 'text', text: JSON.stringify({ message }) }],
    structuredContent: { message },
  };
}
