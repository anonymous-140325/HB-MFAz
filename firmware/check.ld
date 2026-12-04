/* Added to the link as an extra input file: fails the build if static RAM reaches the PUF region (SRAM byte 7168 = 0x20001C00 and up). */
ASSERT(_ebss <= 0x20001C00, "static RAM runs into the PUF region (SRAM byte 7168 and up)");
