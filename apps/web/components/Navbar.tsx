"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { Plus, BarChart3, ShieldCheck } from "lucide-react";
import { WebSentryLogo } from "@/components/WebSentryLogo";

export function Navbar() {
  const pathname = usePathname();

  const isHome = pathname === "/";
  const isScans = pathname.startsWith("/scans") || pathname.startsWith("/scan/");

  return (
    <header className="border-b border-[#E5E5E5] sticky top-0 z-50 bg-white/95 backdrop-blur-md shadow-[0_1px_3px_rgba(0,0,0,0.03)] transition-all">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-15 flex items-center justify-between">
        {/* Brand with Logo */}
        <Link href="/" className="flex items-center group py-1">
          <WebSentryLogo size={36} withText={true} />
        </Link>

        {/* Center: Live engine status pill (hidden on smallest screens) */}
        <div className="hidden md:flex items-center gap-2 px-3 py-1 bg-[#F2F2F2] border border-[#E5E5E5] rounded-full text-xs text-[#606060]">
          <span className="w-2 h-2 rounded-full bg-[#2BA640] animate-pulse"></span>
          <span className="font-medium text-[#0F0F0F]">DAST Engine</span>
          <span>·</span>
          <span>20 Active Checks</span>
          <span>·</span>
          <span className="text-[#065FD4] font-medium">4 Categories</span>
        </div>

        {/* Nav Links */}
        <nav className="flex items-center gap-2.5">
          <Link
            href="/scans"
            className={`px-4 py-2 text-xs font-semibold rounded-full transition-all flex items-center gap-1.5 ${
              isScans
                ? "bg-[#0F0F0F] text-white shadow-sm"
                : "text-[#606060] hover:text-[#0F0F0F] hover:bg-[#F2F2F2]"
            }`}
          >
            <BarChart3 className="w-3.5 h-3.5" />
            <span>Assessments</span>
          </Link>

          <Link
            href="/scan/new"
            className="btn-broadcast text-xs h-8.5 px-4 flex items-center gap-1.5 shadow-sm"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Launch Scan</span>
          </Link>
        </nav>
      </div>
    </header>
  );
}
