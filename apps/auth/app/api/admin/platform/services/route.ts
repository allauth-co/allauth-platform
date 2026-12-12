import { serviceAdministration } from "@/lib/managed/admin";

export const GET = (request: Request) => serviceAdministration(request);
export const PATCH = GET;
