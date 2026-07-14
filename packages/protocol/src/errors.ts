// Single error registry (§8). Wire form is RFC 9457 problem+json on every non-OAuth endpoint.

export const ERRORS = {
  malformed: { status: 400, title: 'Malformed request' },
  unauthorized: { status: 401, title: 'Authentication required' },
  forbidden: { status: 403, title: 'Forbidden' },
  not_found: { status: 404, title: 'Not found' },
  conflict: { status: 409, title: 'Conflict' },
  constraint_exceeded: { status: 409, title: 'Cumulative constraint exceeded' },
  unknown_action_type: { status: 422, title: 'Unknown action type' },
  unknown_vocab: { status: 422, title: 'Unknown vocabulary item' },
  invalid_action_params: { status: 422, title: 'Invalid action params' },
  subject_required: { status: 422, title: 'Responsible decider could not be resolved' },
  unprocessable: { status: 422, title: 'Unprocessable' },
  version: { status: 426, title: 'Unsupported protocol version' },
  rate_limited: { status: 429, title: 'Too many requests' },
} as const;

export type ErrorCode = keyof typeof ERRORS;

export interface Problem {
  type: string;
  title: string;
  status: number;
  detail?: string;
  code: ErrorCode;
  request_id?: string;
  [k: string]: unknown;
}

export function problem(code: ErrorCode, detail?: string, extra?: Record<string, unknown>): Problem {
  const e = ERRORS[code];
  return { type: `urn:az:error:${code}`, title: e.title, status: e.status, code, ...(detail ? { detail } : {}), ...extra };
}

export class ApiError extends Error {
  constructor(public code: ErrorCode, public detail?: string, public extra?: Record<string, unknown>) {
    super(detail ?? code);
    this.name = 'ApiError';
  }
  toProblem(request_id?: string): Problem {
    return problem(this.code, this.detail, { ...this.extra, ...(request_id ? { request_id } : {}) });
  }
}
