import { SignJWT, jwtVerify } from 'jose';
// @ts-ignore
import encryptedCsv from './users.enc';

export interface Env {
  FILE_SECRET: string;
  JWT_SECRET: string;
}

// VARIABEL CACHE DI MEMORI (Bertahan selama Worker instance aktif)
let cachedUsers: Record<string, string>[] | null = null;

// Helper: Konversi Hex ke Uint8Array
const hexToBytes = (hex: string) =>
  new Uint8Array(hex.match(/.{1,2}/g)!.map((byte) => parseInt(byte, 16)));

// Helper: Parser CSV yang aman terhadap tanda koma di dalam teks (misal: "Jl. Mawar, No. 5")
function parseCsvSafe(csvText: string): Record<string, string>[] {
  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentVal = '';
  let insideQuotes = false;

  for (let i = 0; i < csvText.length; i++) {
    const char = csvText[i];
    const nextChar = csvText[i + 1];

    if (char === '"') {
      if (insideQuotes && nextChar === '"') {
        currentVal += '"'; // Handle escaped quotes ("")
        i++;
      } else {
        insideQuotes = !insideQuotes;
      }
    } else if (char === ',' && !insideQuotes) {
      currentRow.push(currentVal.trim());
      currentVal = '';
    } else if ((char === '\n' || (char === '\r' && nextChar === '\n')) && !insideQuotes) {
      if (char === '\r') i++;
      currentRow.push(currentVal.trim());
      if (currentRow.some((cell) => cell !== '')) rows.push(currentRow);
      currentRow = [];
      currentVal = '';
    } else {
      currentVal += char;
    }
  }

  // Push baris terakhir jika tidak diakhiri newline
  if (currentVal !== '' || currentRow.length > 0) {
    currentRow.push(currentVal.trim());
    if (currentRow.some((cell) => cell !== '')) rows.push(currentRow);
  }

  if (rows.length === 0) return [];
  const headers = rows[0];

  return rows.slice(1).map((values) => {
    const userObj: Record<string, string> = {};
    headers.forEach((header, index) => {
      userObj[header] = values[index] ?? '';
    });
    return userObj;
  });
}

// Helper: Dekripsi + Simpan ke Cache Memori
async function getUsers(passphrase: string): Promise<Record<string, string>[]> {
  // Jika sudah ada di memori, langsung kembalikan tanpa dekripsi ulang!
  if (cachedUsers !== null) {
    return cachedUsers;
  }

  const [saltHex, ivHex, authTagHex, cipherHex] = encryptedCsv.trim().split(':');
  const salt = hexToBytes(saltHex);
  const iv = hexToBytes(ivHex);
  const authTag = hexToBytes(authTagHex);
  const ciphertext = hexToBytes(cipherHex);

  const combined = new Uint8Array(ciphertext.length + authTag.length);
  combined.set(ciphertext);
  combined.set(authTag, ciphertext.length);

  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const cryptoKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );

  const decryptedBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, combined);
  const csvText = new TextDecoder().decode(decryptedBuffer);

  // Simpan hasil parsing ke cache memori
  cachedUsers = parseCsvSafe(csvText);
  return cachedUsers;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const jwtSecret = new TextEncoder().encode(env.JWT_SECRET);

    // 1. ENDPOINT LOGIN
    if (url.pathname === '/login' && request.method === 'POST') {
      try {
        const { callsign, password } = (await request.json()) as any;
        const users = await getUsers(env.FILE_SECRET);

        const user = users.find((u) => u.callsign === callsign && u.password === password);
        if (!user) {
          return Response.json({ error: 'Callsign atau password salah' }, { status: 401 });
        }

        const token = await new SignJWT({ id: user.id, callsign: user.callsign })
          .setProtectedHeader({ alg: 'HS256' })
          .setIssuedAt()
          .setExpirationTime('2h')
          .sign(jwtSecret);

        return Response.json({ token });
      } catch {
        return Response.json({ error: 'Format request tidak valid' }, { status: 400 });
      }
    }

    // 2. ENDPOINT AMBIL DATA USER (TERPROTEKSI JWT)
    if (url.pathname === '/user' && request.method === 'GET') {
      const authHeader = request.headers.get('Authorization');
      if (!authHeader?.startsWith('Bearer ')) {
        return Response.json({ error: 'Akses ditolak: Token dibutuhkan' }, { status: 401 });
      }

      try {
        const token = authHeader.split(' ')[1];
        const { payload } = await jwtVerify(token, jwtSecret);
        const users = await getUsers(env.FILE_SECRET);

        const user = users.find((u) => u.id === payload.id);
        if (!user) return Response.json({ error: 'Data tidak ditemukan' }, { status: 404 });

        // Jangan pernah kirimkan password ke response API
        const { password, ...safeUserData } = user;
        return Response.json(safeUserData);
      } catch {
        return Response.json({ error: 'Token tidak valid atau kedaluwarsa' }, { status: 403 });
      }
    }

    return Response.json({ error: 'Endpoint tidak ditemukan' }, { status: 404 });
  },
};
