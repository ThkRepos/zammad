// Copyright (C) 2012-2026 Zammad Foundation, https://zammad-foundation.org/

/**
 * The people who asked to sign in and what the main users decided about them, in one JSON file.
 * Read again for every decision, so a change needs no restart, and also not one made on the command line.
 * A broken file admits nobody. All steps are synchronous, so two requests cannot overwrite each other.
 */
import { readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { isUuid } from './gtb.mjs';

/** Somebody who never gets an answer gives way to newer people. */
const MAX_WAITING = 50;
const STATES = new Set(['WAITING', 'ACTIVE', 'BLOCKED']);

/** A change that the main user has to be told about, by its code. */
export class Refused extends Error {}

function readIfThere(path) {
  try {
    return readFileSync(path, 'utf8');
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
}

const cleanName = (value) => (typeof value === 'string' ? value.replace(/[\p{Cc}\p{Cf}\s]+/gu, ' ').trim() : '');

export class People {
  /** @param {{ file: string }} options */
  constructor({ file }) {
    this.file = file;
  }

  /** @returns {Map<string, { name: string, state: string, admin: boolean, since: string }>} */
  #read() {
    const text = readIfThere(this.file);
    if (text === null) return new Map();
    const entries = Object.entries(JSON.parse(text));
    if (!entries.every(([uuid, entry]) => isUuid(uuid) && STATES.has(entry?.state))) throw new Error('people file is broken');
    return new Map(entries);
  }

  #write(people) {
    const next = `${this.file}.${process.pid}.new`;
    try {
      writeFileSync(next, `${JSON.stringify(Object.fromEntries(people), null, 2)}\n`, { mode: 0o600, flush: true });
      renameSync(next, this.file);
    } catch (error) {
      rmSync(next, { force: true });
      throw error;
    }
  }

  /** @returns {string|null} the name, or null for somebody who may not sign in */
  name(uuid) {
    const entry = this.#read().get(uuid);
    return entry?.state === 'ACTIVE' ? entry.name : null;
  }

  isAdmin(uuid) {
    const entry = this.#read().get(uuid);
    return entry?.state === 'ACTIVE' && entry.admin === true;
  }

  /** Puts a new person on the waiting list. @returns {string} the state of the person */
  meet(uuid) {
    const people = this.#read();
    const known = people.get(uuid);
    if (known) return known.state;
    const waiting = [...people].filter(([, { state }]) => state === 'WAITING');
    for (const [old] of waiting.slice(0, Math.max(0, waiting.length - MAX_WAITING + 1))) people.delete(old);
    people.set(uuid, { name: '', state: 'WAITING', admin: false, since: new Date().toISOString() });
    this.#write(people);
    return 'WAITING';
  }

  list() {
    return [...this.#read()].map(([person, { name, state, admin, since }]) => ({ person, name, state, admin, since }));
  }

  /** @param {'allow'|'block'|'admin'|'member'} action */
  change(uuid, action, name) {
    const people = this.#read();
    const entry = people.get(uuid);
    if (!entry) throw new Refused('UNKNOWN');
    const since = new Date().toISOString();
    if (action === 'allow' && entry.state !== 'ACTIVE') {
      const given = cleanName(name) || entry.name;
      if (!given || given.length > 128) throw new Refused('NAME');
      people.set(uuid, { name: given, state: 'ACTIVE', admin: false, since });
    } else if (action === 'block' && entry.state !== 'BLOCKED') {
      people.set(uuid, { ...entry, state: 'BLOCKED', admin: false, since });
    } else if ((action === 'admin' || action === 'member') && entry.state === 'ACTIVE') {
      people.set(uuid, { ...entry, admin: action === 'admin' });
    } else {
      throw new Refused('STATE');
    }
    // Without a main user nobody could be let in any more.
    if (entry.admin && ![...people.values()].some(({ state, admin }) => state === 'ACTIVE' && admin)) throw new Refused('LAST');
    this.#write(people);
  }

  /** For the command line on the server: the first main user, and the way back if no main user is left. `wanted` is a UUID or a code from the page. */
  appoint(wanted, name) {
    const people = this.#read();
    const start = wanted.toLowerCase().replace(/\s/g, '');
    const known = /^[0-9a-f]{8}$/.test(start) ? [...people.keys()].filter((person) => person.startsWith(start)) : [start];
    if (known.length !== 1 || !isUuid(known[0])) throw new Error('This is neither a GTB UUID nor the code of a person who has signed in here.');
    const [uuid] = known;
    const given = cleanName(name) || people.get(uuid)?.name;
    if (!given || given.length > 128) throw new Error('A name with at most 128 characters is needed.');
    people.set(uuid, { name: given, state: 'ACTIVE', admin: true, since: new Date().toISOString() });
    this.#write(people);
    return given;
  }
}
