import { Compass } from "lucide-react";
import { Link } from "react-router";
import { EmptyState, PageHeader } from "@/components/bits";
import { Button } from "@/components/ui/button";

export default function NotFoundPage() {
  return (
    <>
      <PageHeader title="Page not found" />
      <EmptyState
        icon={Compass}
        title="There is nothing at this address"
        description="Check the link, or go back to the overview."
        action={
          <Button asChild variant="outline" size="sm">
            <Link to="/">Overview</Link>
          </Button>
        }
      />
    </>
  );
}
