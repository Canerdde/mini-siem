/**
 * Home Page - Redirects to Dashboard
 */
"use client";

import { useEffect, useRef } from "react";
import { useRouter } from "next/navigation";

export default function Home() {
  const router = useRouter();
  const redirected = useRef(false);
  
  useEffect(() => {
    if (redirected.current) return;
    redirected.current = true;
    router.replace("/dashboard");
  }, [router]);
  
  return (
    <div className="flex items-center justify-center min-h-screen">
      <div className="text-center">
        <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-cyan-500 mx-auto"></div>
        <p className="mt-4 text-gray-400">Redirecting to dashboard...</p>
      </div>
    </div>
  );
}

