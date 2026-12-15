import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { AuditTable, REQUEST_KINDS } from "@/components/AuditTable";

export function ActivityPage({ onTestTitle, onOpenService }: {
  onTestTitle?: (service: "radarr" | "sonarr", id: number) => void;
  onOpenService?: (service: string) => void;
} = {}) {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Activity</CardTitle>
        <CardDescription>
          Requests, quality decisions, and blocked calls.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <AuditTable presetKind="success,denied,auth-failed" kindOptions={REQUEST_KINDS} presetCaller="radarr,sonarr,unknown" showCallerFilter={false} activity onTestTitle={onTestTitle} onOpenService={onOpenService} />
      </CardContent>
    </Card>
  );
}
