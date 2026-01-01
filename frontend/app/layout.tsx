/**
 * Root Layout
 */
import type { Metadata } from "next";
import "./globals.css";
import Navbar from "@/components/Navbar";
import { Toaster } from "react-hot-toast";

export const metadata: Metadata = {
  title: "Mini SIEM - Security Dashboard",
  description: "Security Information and Event Management System",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body className="bg-siem-dark min-h-screen">
        <Navbar />
        <main>{children}</main>
        <Toaster
          position="top-right"
          reverseOrder={false}
          gutter={8}
          toastOptions={{
            duration: 5000,
            style: {
              background: "#1a1f3a",
              color: "#fff",
              border: "1px solid #2a2f4a",
              borderRadius: "8px",
              padding: "16px",
              boxShadow: "0 10px 25px rgba(0, 0, 0, 0.5)",
            },
            success: {
              duration: 3000,
              iconTheme: {
                primary: "#00ff88",
                secondary: "#fff",
              },
            },
            error: {
              duration: 4000,
              iconTheme: {
                primary: "#ff4444",
                secondary: "#fff",
              },
            },
          }}
        />
      </body>
    </html>
  );
}

