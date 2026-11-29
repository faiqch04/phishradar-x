import "./globals.css";
import Navbar from "@/components/Navbar";
export const metadata = { title: "PHISHRADAR X", description: "Real-time AI phishing detection — emails, URLs, live threat radar" };
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (<html lang="en"><body><Navbar />{children}</body></html>);
}
