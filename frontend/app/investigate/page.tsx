import { redirect } from "next/navigation";

export default function InvestigateIndexPage() {
  // The alert queue is the canonical entry point. A hardcoded alert id would
  // strand users on a record that may not exist in this database.
  redirect("/alerts");
}
