import { NextResponse } from 'next/server';

export async function POST(request) {
  let payload = null;
  try {
    payload = await request.json();
  } catch {
    payload = null;
  }
  return NextResponse.json({
    received: true,
    event: payload && typeof payload === 'object' ? payload.event ?? 'unknown' : 'unknown',
  });
}
