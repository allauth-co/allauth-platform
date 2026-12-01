/** Narrow storage interface for the optional in-memory control query backend. */
export interface ControlFilter {
	field: string;
	operator?: "gt" | "gte" | "lt" | "lte" | "in";
	value: string | Date | boolean | string[];
}
interface Query {
	model: string;
	where?: ControlFilter[];
	select?: string[];
	limit?: number;
	offset?: number;
	sortBy?: { field: string; direction: "asc" | "desc" };
}
export interface ControlReadAdapter {
	findMany<T>(query: Query): Promise<T[]>;
	findOne<T>(query: Query & { where: ControlFilter[] }): Promise<T | null>;
	count(query: Query): Promise<number>;
	deleteMany(query: Query & { where: ControlFilter[] }): Promise<number>;
}
