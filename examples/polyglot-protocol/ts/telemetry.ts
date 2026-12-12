export interface TelemetryEvent {
  event: string;
  detail: string;
}

export function parseTelemetryEvent(raw: string): TelemetryEvent | null {
  const parsed = JSON.parse(raw) as TelemetryEvent;
  switch (parsed.event) {
    case "session_open":
      return parsed;
    case "frame_drop":
      return parsed;
    default:
      return null;
  }
}
