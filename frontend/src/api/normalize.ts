export function getId(obj: Record<string, unknown> | null | undefined): string {
  if (!obj) return "";
  for (const k of ["id", "_id", "project_id", "assessment_id", "upload_id"]) {
    const v = obj[k];
    if (typeof v === "string" && v) return v;
  }
  return "";
}

export function asArray<T>(value: unknown): T[] {
  if (Array.isArray(value)) return value as T[];
  if (value && typeof value === "object") {
    for (const k of ["items", "projects", "assessments", "findings", "uploads", "variants", "data"]) {
      const v = (value as Record<string, unknown>)[k];
      if (Array.isArray(v)) return v as T[];
    }
  }
  return [];
}
