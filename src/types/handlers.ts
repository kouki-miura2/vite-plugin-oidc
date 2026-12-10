/**
 * Minimal HTTP types, to avoid depending on Node or Vite types
 */

export interface Request {
  url?: string
  method?: string
  headers: Record<string, string | string[] | undefined>
  body?: unknown
  socket?: { encrypted?: boolean }
  query?: Record<string, string>
  readable?: boolean
  on?(event: 'data', listener: (chunk: Buffer) => void): void
  on?(event: 'end', listener: () => void): void
  on?(event: 'error', listener: (error: Error) => void): void
  on?(event: string, listener: (...args: unknown[]) => void): void
}

export interface Response {
  statusCode?: number
  headersSent?: boolean
  setHeader(name: string, value: string): void
  end(data?: string): void
}
