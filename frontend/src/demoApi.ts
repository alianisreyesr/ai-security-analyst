import { demoEvents } from "./demo";
import type {
  AnalysisRunResponse,
  BatchIngestResponse,
  EventItem,
  EventListResponse,
  HealthResponse,
  SourceStatisticsResponse,
  ThreatItem,
  ThreatListResponse,
  ThreatTimelineResponse,
} from "./types";

const BASE_EVENTS: EventItem[] = demoEvents.map((item, idx) => ({
  id: idx + 1,
  timestamp: item.timestamp,
  source_ip: item.source_ip,
  destination_ip: item.destination_ip,
  source_port: item.source_port,
  destination_port: item.destination_port,
  protocol: item.protocol,
  event_type: item.event_type,
  username: item.username,
  source: item.source,
  created_at: item.timestamp,
}));

const BASE_THREATS: ThreatItem[] = [
  {
    id: 1,
    rule_id: "auth.brute_force",
    title: "Repeated SSH authentication failures against privileged account",
    source_ip: "203.0.113.42",
    risk_score: 86,
    severity: "critical",
    first_seen: "2026-09-22T12:00:00Z",
    last_seen: "2026-09-22T12:01:40Z",
    event_count: 6,
    mitre: [{ technique_id: "T1110", name: "Brute Force", tactic: "Credential Access" }],
  },
  {
    id: 2,
    rule_id: "network.port_scan",
    title: "Sequential TCP port probing across denied firewall rules",
    source_ip: "198.51.100.77",
    risk_score: 74,
    severity: "high",
    first_seen: "2026-09-22T12:05:00Z",
    last_seen: "2026-09-22T12:06:28Z",
    event_count: 12,
    mitre: [{ technique_id: "T1046", name: "Network Service Discovery", tactic: "Discovery" }],
  },
];

let currentEvents: EventItem[] = [...BASE_EVENTS].reverse();

export const demoApi = {
  health: async (): Promise<HealthResponse> => ({ status: "healthy" }),
  events: async (limit = 50): Promise<EventListResponse> => ({
    total: currentEvents.length,
    limit,
    offset: 0,
    items: currentEvents.slice(0, limit),
  }),
  threats: async (limit = 50): Promise<ThreatListResponse> => ({
    total: BASE_THREATS.length,
    limit,
    offset: 0,
    items: BASE_THREATS.slice(0, limit),
  }),
  sourceStatistics: async (): Promise<SourceStatisticsResponse> => ({
    items: [
      { source_ip: "203.0.113.42", threat_count: 1, max_risk_score: 86, last_seen: "2026-09-22T12:01:40Z" },
      { source_ip: "198.51.100.77", threat_count: 1, max_risk_score: 74, last_seen: "2026-09-22T12:06:28Z" },
    ],
  }),
  threatTimeline: async (id: number): Promise<ThreatTimelineResponse> => {
    const threat = BASE_THREATS.find((t) => t.id === id) ?? BASE_THREATS[0];
    const matching = currentEvents
      .filter((e) => e.source_ip === threat.source_ip)
      .map((e) => ({
        id: e.id,
        timestamp: e.timestamp,
        event_type: e.event_type,
        source: e.source,
        source_ip: e.source_ip,
        destination_ip: e.destination_ip,
        source_port: e.source_port,
        destination_port: e.destination_port,
        username: e.username,
      }));
    return {
      threat_id: threat.id,
      rule_id: threat.rule_id,
      total: matching.length,
      limit: 200,
      offset: 0,
      events: matching,
    };
  },
  ingest: async (_format: "json" | "csv" | "log" | "txt", _content: string): Promise<BatchIngestResponse> => {
    currentEvents = [...BASE_EVENTS].reverse();
    return {
      accepted: BASE_EVENTS.length,
      rejected: 0,
      event_ids: BASE_EVENTS.map((e) => e.id),
      errors: [],
    };
  },
  analyze: async (): Promise<AnalysisRunResponse> => ({
    analyzed_event_limit: 5000,
    threats: BASE_THREATS.map((t) => ({
      id: t.id,
      rule_id: t.rule_id,
      title: t.title,
      source_ip: t.source_ip,
      risk_score: t.risk_score,
      severity: t.severity,
      event_ids: currentEvents.filter((e) => e.source_ip === t.source_ip).map((e) => e.id),
      evidence: { synthetic_demo: true, event_count: t.event_count },
    })),
  }),
};
