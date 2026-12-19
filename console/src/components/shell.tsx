import { Activity, LayoutDashboard, ListChecks, LogOut, Menu, Monitor, Moon, Network, Settings, Siren, Sun, Target, type LucideIcon } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, NavLink, useLocation } from "react-router";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { useTheme, type Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { Logo } from "./logo";

type NavItem = { href: string; label: string; icon: LucideIcon };
type NavGroup = { id: string; label: string | null; items: NavItem[] };

const NAV: NavGroup[] = [
  {
    id: "monitor",
    label: "Monitor",
    items: [
      { href: "/", label: "Overview", icon: LayoutDashboard },
      { href: "/events", label: "Events", icon: Activity },
      { href: "/incidents", label: "Incidents", icon: Siren },
    ],
  },
  {
    id: "protect",
    label: "Protect",
    items: [
      { href: "/decoys", label: "Decoys", icon: Target },
      { href: "/rules", label: "Rules", icon: ListChecks },
      { href: "/gateway", label: "Gateway", icon: Network },
    ],
  },
];
const FOOTER: NavItem[] = [{ href: "/settings", label: "Settings", icon: Settings }];

// Rail rows, as in SafeNow's components/app/rail.tsx
const NAV_ROW = "flex h-9 items-center gap-3 rounded-md px-2.5 text-[14px] outline-none transition-colors focus-visible:ring-2 focus-visible:ring-white/30";
const NAV_ROW_IDLE = "text-rail-muted hover:bg-rail-hover hover:text-rail-foreground";

function isActive(path: string, href: string) {
  return href === "/" ? path === "/" : path === href || path.startsWith(href + "/");
}

function RailLink({ item, onClick }: { item: NavItem; onClick?: () => void }) {
  const Icon = item.icon;
  return (
    <NavLink to={item.href} end={item.href === "/"} onClick={onClick} className={({ isActive: a }) => cn(NAV_ROW, a ? "bg-rail-active font-medium text-rail-foreground" : NAV_ROW_IDLE)}>
      {({ isActive: a }) => (
        <>
          <Icon className={cn("size-[17px]", !a && "opacity-80")} strokeWidth={1.8} />
          <span className="flex-1 truncate">{item.label}</span>
        </>
      )}
    </NavLink>
  );
}

function Sidebar({ version, onNavigate }: { version?: string; onNavigate?: () => void }) {
  return (
    <div className="flex h-full flex-col bg-rail text-rail-foreground">
      <div className="px-3 pt-4">
        <Link to="/" className="mb-2 block rounded-md px-2 py-1 outline-none focus-visible:ring-2 focus-visible:ring-white/30" onClick={onNavigate} aria-label="Flytrap overview">
          <Logo className="text-rail-foreground" />
        </Link>
      </div>
      <nav aria-label="Main" className="scrollbar-rail mt-3 flex-1 overflow-y-auto px-3 pb-3">
        {NAV.map((g, i) => (
          <div key={g.id} className={cn(i > 0 && "mt-4")}>
            {g.label && <div className="flex h-8 items-center px-2.5 text-[12px] font-medium text-rail-muted/75">{g.label}</div>}
            <div className="space-y-px">
              {g.items.map((n) => (
                <RailLink key={n.href} item={n} onClick={onNavigate} />
              ))}
            </div>
          </div>
        ))}
      </nav>
      <div className="space-y-px border-t border-rail-line px-3 py-2.5">
        {FOOTER.map((n) => (
          <RailLink key={n.href} item={n} onClick={onNavigate} />
        ))}
        {version && <div className="px-2.5 pt-2 pb-0.5 font-mono text-[11px] text-rail-muted/70">Flytrap {version}</div>}
      </div>
    </div>
  );
}

export function Shell({ children, version, onSignOut }: { children: ReactNode; version?: string; onSignOut: () => void }) {
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const group = NAV.find((g) => g.items.some((n) => isActive(pathname, n.href)));
  const current = [...NAV.flatMap((g) => g.items), ...FOOTER].find((n) => isActive(pathname, n.href));

  return (
    <div className="flex min-h-screen bg-background">
      <a href="#main" className="sr-only z-50 rounded-md bg-background px-3 py-2 focus:not-sr-only focus:fixed focus:top-2 focus:left-2">
        Skip to content
      </a>
      {/* The rail's colour runs the full height of the page; the menu itself stays in view */}
      <div className="hidden w-[232px] shrink-0 bg-rail md:block print:hidden">
        <aside className="sticky top-0 h-screen">
          <Sidebar version={version} />
        </aside>
      </div>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="left" className="w-[260px] border-0 bg-rail p-0 [&>button]:text-rail-foreground">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <Sidebar version={version} onNavigate={() => setOpen(false)} />
        </SheetContent>
      </Sheet>

      <div className="page-col min-w-0 flex-1">
        <header className="page-bar sticky top-0 z-30 flex h-14 items-center gap-3 border-b bg-background/90 px-4 backdrop-blur sm:px-6 lg:px-10 print:hidden">
          <Button variant="ghost" size="icon-sm" className="-ml-1.5 md:hidden" onClick={() => setOpen(true)} aria-label="Open menu">
            <Menu />
          </Button>
          <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-[13px]">
            <span className="hidden truncate text-muted-foreground sm:inline">Flytrap</span>
            {group?.label && (
              <>
                <span aria-hidden className="hidden text-muted-foreground/50 sm:inline">
                  /
                </span>
                <span className="hidden truncate text-muted-foreground sm:inline">{group.label}</span>
              </>
            )}
            {current && (
              <>
                <span aria-hidden className="hidden text-muted-foreground/50 sm:inline">
                  /
                </span>
                <span className="shrink-0 font-medium">{current.label}</span>
              </>
            )}
          </nav>
          <div className="ml-auto flex items-center gap-1.5">
            <ThemeToggle />
            <DropdownMenu>
              <DropdownMenuTrigger aria-label="Account" className="grid size-8 shrink-0 place-items-center rounded-full bg-foreground text-[11px] font-semibold text-background outline-none transition-opacity hover:opacity-85 focus-visible:ring-[3px] focus-visible:ring-ring/50">
                AD
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-[220px]">
                <DropdownMenuLabel className="font-normal">
                  <div className="text-[13px] font-medium">Admin</div>
                  <div className="text-[12px] text-muted-foreground">Signed in with the admin token</div>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={onSignOut}>
                  <LogOut className="size-4" /> Sign out
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>
        <main id="main" tabIndex={-1} className="mx-auto max-w-[1320px] px-4 pt-5 pb-24 outline-none sm:px-6 lg:px-10 lg:pt-6">
          {children}
        </main>
      </div>
    </div>
  );
}

export function ThemeToggle() {
  const { theme, setTheme } = useTheme();
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="ghost" size="icon-sm" aria-label="Theme">
          <Sun className="text-muted-foreground dark:hidden" />
          <Moon className="hidden text-muted-foreground dark:block" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuRadioGroup value={theme} onValueChange={(v) => setTheme(v as Theme)}>
          <DropdownMenuRadioItem value="light">
            <Sun className="size-4" /> Light
          </DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="dark">
            <Moon className="size-4" /> Dark
          </DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="system">
            <Monitor className="size-4" /> System
          </DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
