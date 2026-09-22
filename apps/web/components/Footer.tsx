import Link from "next/link";
import { WebSentryLogo } from "@/components/WebSentryLogo";

export function Footer() {
  return (
    <footer className="border-t border-[#E5E5E5] bg-white mt-auto">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-8 space-y-6">
        {/* Top row */}
        <div className="flex flex-col sm:flex-row justify-between items-start sm:items-center gap-4">
          <Link href="/" className="group flex items-center">
            <WebSentryLogo size={28} withText={true} textClassName="text-[15px]" />
          </Link>

          <div className="flex items-center gap-6 text-xs font-semibold text-[#606060]">
            <Link href="/" className="hover:text-[#FF0000] transition-colors">
              Platform Home
            </Link>
            <Link href="/scan/new" className="hover:text-[#FF0000] transition-colors">
              Launch Assessment
            </Link>
            <Link href="/scans" className="hover:text-[#FF0000] transition-colors">
              Scan Records
            </Link>
          </div>
        </div>

        {/* Responsible Testing Notice */}
        <div className="rounded-xl bg-[#F8F8F8] border border-[#E5E5E5] p-4 text-xs text-[#606060] leading-relaxed">
          <p>
            <strong className="text-[#0F0F0F] font-semibold">Responsible Disclosure Notice — </strong>
            WebSentry executes automated, read-oriented defensive security checks across 4 standard vulnerability categories. All scans are non-destructive. Ensure you hold written authorization prior to testing third-party networks or web applications.
          </p>
        </div>

        {/* Bottom bar */}
        <div className="flex flex-col sm:flex-row items-center justify-between text-xs text-[#909090] gap-2 pt-2 border-t border-[#EEEEEE]">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 rounded-full bg-[#2BA640]"></span>
            <span>WebSentry Security Engine v1.2.0 (20 Checks)</span>
          </div>
          <span>&copy; {new Date().getFullYear()} WebSentry. Red Broadcast Design Standard.</span>
        </div>
      </div>
    </footer>
  );
}
