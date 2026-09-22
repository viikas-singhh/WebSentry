import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";

export async function GET(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> }
) {
  try {
    const { id } = await params;

    const finding = await prisma.finding.findUnique({
      where: { id },
      include: {
        scan: {
          include: {
            target: true,
          },
        },
      },
    });

    if (!finding) {
      return NextResponse.json({ error: "Finding not found." }, { status: 404 });
    }

    return NextResponse.json({ finding });
  } catch (error: any) {
    console.error("Error retrieving finding:", error);
    return NextResponse.json(
      { error: "Failed to retrieve finding." },
      { status: 500 }
    );
  }
}
