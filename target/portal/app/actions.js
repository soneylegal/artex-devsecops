'use server';

import fs from 'node:fs';
import path from 'node:path';
import { cookies } from 'next/headers';
import { revalidatePath } from 'next/cache';
import { redirect } from 'next/navigation';
import { getBrokers } from '../lib/data';

const dataDir = path.join(process.cwd(), 'data');
const uploadsDir = path.join(dataDir, 'uploads');

export async function submitClaim(formData) {
  const brokerId = String(formData.get('broker_id') || 'unassigned').slice(0, 64);
  const policyNumber = String(formData.get('policy_number') || '').trim().slice(0, 64);
  const description = String(formData.get('description') || '').trim().slice(0, 2000);
  const file = formData.get('file');

  if (!policyNumber) {
    redirect('/claims?error=missing-policy');
  }
  if (!file || typeof file === 'string') {
    redirect('/claims?error=missing-file');
  }

  const bytes = Buffer.from(await file.arrayBuffer());
  if (bytes.length > 2 * 1024 * 1024) {
    redirect('/claims?error=file-too-large');
  }

  const originalName = typeof file.name === 'string' && file.name ? file.name : 'upload.bin';
  const safeName =
    path.basename(originalName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(-120) || 'upload.bin';
  const storedName = `${Date.now()}-${safeName}`;

  await fs.promises.mkdir(uploadsDir, { recursive: true });
  await fs.promises.writeFile(path.join(uploadsDir, storedName), bytes);

  const record = {
    id: `CLM-${Date.now()}`,
    broker_id: brokerId,
    policy_number: policyNumber,
    description,
    stored_file: storedName,
    size: bytes.length,
    status: 'received',
  };
  await fs.promises.appendFile(path.join(dataDir, 'claims.jsonl'), `${JSON.stringify(record)}\n`);

  revalidatePath('/claims');
  redirect(`/claims?uploaded=${encodeURIComponent(storedName)}`);
}

export async function login(formData) {
  const username = String(formData.get('username') || '').trim();
  const password = String(formData.get('password') || '');
  const broker = getBrokers().find(
    (candidate) => candidate.username === username && candidate.password === password
  );

  if (!broker) {
    redirect('/login?error=invalid-credentials');
  }

  const store = await cookies();
  store.set('portal_session', `broker:${broker.id}`, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
  });
  redirect('/admin');
}

export async function logout() {
  const store = await cookies();
  store.delete('portal_session');
  redirect('/login');
}
