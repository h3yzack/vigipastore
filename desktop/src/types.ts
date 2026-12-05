export interface Status {
  epoch: number;
  locked: boolean;
  exists: boolean;
  creationEnabled: boolean;
  timeout: number;
}
export interface Summary {
  id: string;
  title: string;
  login: string;
}
export interface VaultRecord extends Summary {
  password: string;
  website: string;
  notes: string;
  tags: string[];
}
export interface Operation {
  kind: string;
  [key: string]: unknown;
}

export type Work = {
  busy: boolean;
  run: (op: Operation) => Promise<unknown>;
  perform: (action: () => Promise<void>) => Promise<void>;
  notify: (text: string) => void;
};
