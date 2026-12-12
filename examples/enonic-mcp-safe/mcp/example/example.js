export function execute(name, args = {}) {
  if (name !== 'echo') throw new Error('unknown tool');
  return { text: String(args.text ?? '') };
}
