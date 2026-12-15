import { Check, ChevronsUpDown, LogOut, Monitor, Moon, PlugZap, Sun } from "lucide-react";
import { useTheme } from "next-themes";

import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { RelayarrLogo } from "@/components/RelayarrLogo";
import { ACCENT_COLORS, useAccent } from "@/accent";

export function NavUser({
  user,
  onLogout,
  onNavigate,
  onOpenMcp,
}: {
  user: {
    name: string;
    email: string;
    avatar: string;
  };
  onLogout: () => void;
  onNavigate: (tab: string) => void;
  onOpenMcp?: () => void;
}) {
  const { isMobile } = useSidebar();
  const { theme, setTheme } = useTheme();
  const [accent, setAccent] = useAccent();
  const activeAccentLabel = ACCENT_COLORS.find((c) => c.id === accent)?.label || "Blue";

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted/60">
                <RelayarrLogo className="size-5" />
              </span>
              <div className="grid flex-1 text-left text-sm leading-tight">
                <span className="truncate font-medium">{user.name}</span>
                <span className="truncate text-xs">{user.email}</span>
              </div>
              <ChevronsUpDown className="ml-auto size-4" />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent className="w-60" side={isMobile ? "bottom" : "right"} align="end" sideOffset={4}>
            <DropdownMenuLabel className="p-0 font-normal">
              <div className="flex items-center gap-2 px-1 py-1.5 text-left text-sm">
                <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-muted/60">
                  <RelayarrLogo className="size-5" />
                </span>
                <div className="grid flex-1 text-left text-sm leading-tight">
                  <span className="truncate font-medium">{user.name}</span>
                  <span className="truncate text-xs">{user.email}</span>
                </div>
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              {onOpenMcp && (
                <DropdownMenuItem onClick={onOpenMcp}>
                  <PlugZap />
                  MCP server
                </DropdownMenuItem>
              )}
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuLabel>Theme</DropdownMenuLabel>
            <DropdownMenuGroup>
              <DropdownMenuItem onClick={() => setTheme("light")}>
                <Sun />
                Light mode
                {theme === "light" && <Check className="ml-auto h-4 w-4" />}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => setTheme("dark")}>
                <Moon />
                Dark mode
                {theme === "dark" && <Check className="ml-auto h-4 w-4" />}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => setTheme("system")}>
                <Monitor />
                System
                {theme === "system" && <Check className="ml-auto h-4 w-4" />}
              </DropdownMenuItem>
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuLabel className="flex items-center justify-between">
              <span>Accent color</span>
              <span className="text-[11px] font-normal text-muted-foreground">{activeAccentLabel}</span>
            </DropdownMenuLabel>
            <div className="grid grid-cols-6 gap-2 px-2 pb-2 pt-1" role="radiogroup" aria-label="Accent color">
              {ACCENT_COLORS.map((c) => {
                const active = accent === c.id;
                return (
                  <button
                    key={c.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    aria-label={c.label}
                    title={c.label}
                    onClick={() => setAccent(c.id)}
                    className={`flex size-6 items-center justify-center rounded-full transition-transform hover:scale-110 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${
                      active ? "ring-2 ring-foreground ring-offset-2 ring-offset-popover" : ""
                    }`}
                    style={{ backgroundColor: c.swatch }}
                  >
                    {active && <Check className="size-3.5 text-white drop-shadow-xs" strokeWidth={3} />}
                  </button>
                );
              })}
            </div>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={onLogout}>
              <LogOut />
              Log out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
