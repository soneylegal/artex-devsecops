import fs from 'node:fs';
import path from 'node:path';

const dataDir = path.join(process.cwd(), 'data');
const uploadsDir = path.join(dataDir, 'uploads');

function readJson(filename) {
  try {
    return JSON.parse(fs.readFileSync(path.join(dataDir, filename), 'utf8'));
  } catch {
    return [];
  }
}

export function getBrokers() {
  return readJson('brokers.json');
}

export function getQuotes() {
  return readJson('quotes.json');
}

export function getDocuments() {
  return readJson('documents.json');
}

export function getClaims() {
  const seeded = readJson('claims.json');
  const submitted = [];
  try {
    const lines = fs.readFileSync(path.join(dataDir, 'claims.jsonl'), 'utf8').split('\n');
    for (const line of lines) {
      if (!line.trim()) continue;
      try {
        submitted.push(JSON.parse(line));
      } catch {
        continue;
      }
    }
  } catch {
    return seeded;
  }
  return [...seeded, ...submitted];
}

export function getUploadedFiles() {
  try {
    return fs
      .readdirSync(uploadsDir)
      .filter((name) => !name.startsWith('.'))
      .sort()
      .reverse();
  } catch {
    return [];
  }
}
