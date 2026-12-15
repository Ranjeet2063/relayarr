import { cn } from "@/lib/utils";

/** Theme-adaptive transparent Relayarr padlock logo (dark charcoal in light mode, crisp white in dark mode). */
export function RelayarrLogo({ className }: { className?: string }) {
  return (
    <>
      <img
        src="/admin/ui/relayarr-icon-light.png"
        alt="Relayarr"
        className={cn("block shrink-0 object-contain dark:hidden", className)}
      />
      <img
        src="/admin/ui/relayarr-icon-dark.png"
        alt="Relayarr"
        className={cn("hidden shrink-0 object-contain dark:block", className)}
      />
    </>
  );
}
