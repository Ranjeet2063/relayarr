import { useEffect, useRef, useState } from "react";
import { Check, ChevronsUpDown, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import type { SearchHit } from "@/api";

interface Props {
  value: string;
  onChange: (name: string) => void;
  onSelectHit?: (hit: SearchHit) => void;
  fetcher?: (q: string) => Promise<SearchHit[]>;
  staticOptions?: string[];
  placeholder?: string;
  className?: string;
}

/** Async combobox: type to search (TMDB/Sonarr/Radarr), click to select the canonical name. */
export function SearchCombobox({ value, onChange, onSelectHit, fetcher, staticOptions, placeholder, className }: Props) {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [options, setOptions] = useState<SearchHit[]>([]);
  const [loading, setLoading] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!open) return;
    if (staticOptions) {
      setOptions(staticOptions.map((n, i) => ({ id: i, name: n, detail: "" })));
      return;
    }
    if (!fetcher) return;
    if (timer.current) clearTimeout(timer.current);
    if (input.trim().length < 2) {
      setOptions([]);
      return;
    }
    setLoading(true);
    timer.current = setTimeout(async () => {
      try {
        setOptions(await fetcher(input.trim()));
      } catch {
        setOptions([]);
      } finally {
        setLoading(false);
      }
    }, 250);
    return () => { if (timer.current) clearTimeout(timer.current); };
  }, [input, open, fetcher, staticOptions]);

  const pick = (name: string, hit?: SearchHit) => {
    onChange(name);
    if (hit) onSelectHit?.(hit);
    setInput("");
    setOpen(false);
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="outline" role="combobox" aria-expanded={open} className={cn("w-64 justify-between font-normal", className)}>
          <span className="truncate">{value || placeholder || "Select…"}</span>
          <span className="flex items-center gap-1">
            {value && (
              <span
                role="button"
                tabIndex={-1}
                className="rounded-full p-0.5 hover:bg-accent"
                onClick={(e) => { e.stopPropagation(); onChange(""); }}
              >
                <X className="size-3.5" />
              </span>
            )}
            <ChevronsUpDown className="h-4 w-4 shrink-0 opacity-50" />
          </span>
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-[min(20rem,calc(100vw-2rem))] p-0" align="start">
        <Command shouldFilter={!fetcher}>
          <CommandInput placeholder={placeholder || "Type to search…"} value={input} onValueChange={setInput} />
          <CommandList>
            <CommandEmpty>{loading ? "Searching…" : fetcher ? "Type at least 2 characters." : "No results."}</CommandEmpty>
            <CommandGroup>
              {options.map((o) => (
                <CommandItem key={o.id} value={`${o.name} ${o.id}`} onSelect={() => pick(o.name, o)}>
                  <Check className={cn("mr-2 h-4 w-4", value === o.name ? "opacity-100" : "opacity-0")} />
                  <span className="flex-1 truncate">{o.name}</span>
                  {o.detail && <span className="text-xs text-muted-foreground">{o.detail}</span>}
                </CommandItem>
              ))}
              {fetcher && /^\d+$/.test(input.trim()) && onSelectHit && (
                <CommandItem value={`id-${input.trim()}`} onSelect={() => pick(`#${input.trim()}`, { id: Number(input.trim()), name: `#${input.trim()}`, detail: "" })}>
                  <span className="ml-2">Use ID #{input.trim()}</span>
                </CommandItem>
              )}
              {fetcher && !/^\d+$/.test(input.trim()) && input.trim().length >= 2 && !options.some((o) => o.name.toLowerCase() === input.trim().toLowerCase()) && (
                <CommandItem value={`use-${input}`} onSelect={() => pick(input.trim())}>
                  <span className="ml-6">Use “{input.trim()}” as typed</span>
                </CommandItem>
              )}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}
