// In-memory tables keyed by id. Iteration follows insertion order.
class Table {
  #rows = new Map();

  get(id) {
    return this.#rows.get(id) ?? null;
  }

  insert(row) {
    if (this.#rows.has(row.id)) throw new Error(`duplicate id ${row.id}`);
    this.#rows.set(row.id, row);
    return row;
  }

  set(id, row) {
    this.#rows.set(id, row);
    return row;
  }

  find(predicate) {
    for (const row of this.#rows.values()) {
      if (predicate(row)) return row;
    }
    return null;
  }

  filter(predicate) {
    return [...this.#rows.values()].filter(predicate);
  }

  all() {
    return [...this.#rows.values()];
  }
}

export const TABLES = [
  'users',
  'orgs',
  'memberships',
  'projects',
  'apiKeys',
  'invitations',
  'topups',
  'ledger',
  'usage',
  'webhooks',
  'deliveries',
];

export function createStore() {
  return Object.fromEntries(TABLES.map((name) => [name, new Table()]));
}
