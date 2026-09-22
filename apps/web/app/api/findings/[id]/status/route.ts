import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

const VALID_STATUSES = ["OPEN", "REVIEWED", "FALSE_POSITIVE", "ACCEPTED_RISK", "RESOLVED"];

export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;
    const body = await req.json();
    const { status } = body;

    if (!status || !VALID_STATUSES.includes(status.toUpperCase())) {
      return NextResponse.json(
        { error: `Invalid status. Must be one of: ${VALID_STATUSES.join(", ")}` },
        { status: 400 }
      );
    }

    const updated = await prisma.finding.update({
      where: { id },
      data: {
        status: status.toUpperCase(),
      },
    });

    return NextResponse.json({ finding: updated });
  } catch (error: any) {
    console.error("Error updating finding status:", error);
    return NextResponse.json(
      { error: "Failed to update finding status." },
      { status: 500 }
    );
  }
}
