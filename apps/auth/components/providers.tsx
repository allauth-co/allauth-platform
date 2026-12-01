"use client";
import { QueryClientProvider } from "@tanstack/react-query";
import { Suspense } from "react";
import { getQueryClient } from "@/data/query-client";
import { ThemeProvider } from "./theme-provider";
import { Toaster } from "./ui/sonner";
export default function Providers({ children }: { children: React.ReactNode }) {
	return (
		<ThemeProvider attribute="class" defaultTheme="light">
			<QueryClientProvider client={getQueryClient()}>
				<Toaster richColors closeButton />
				<Suspense
					fallback={
						<p role="status" className="p-5 text-muted-foreground">
							Loading AllAuth…
						</p>
					}
				>
					{children}
				</Suspense>
			</QueryClientProvider>
		</ThemeProvider>
	);
}
