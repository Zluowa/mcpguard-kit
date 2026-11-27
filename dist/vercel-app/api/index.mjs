import { createVercelHandler } from '../lib/handler.mjs';

let cachedHandler = null;

export default async function handler(req, res) {
  if (!cachedHandler) {
    cachedHandler = createVercelHandler(process.env);
  }
  return cachedHandler(req, res);
}
