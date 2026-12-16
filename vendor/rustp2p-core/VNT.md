This copy of rustp2p-core is based on upstream commit
7d3ac1d9416e578abd57455fba1b0d461d5328e8. VNT adds support for setting a
Linux transport socket mark during socket creation.
VNT also passes its automatic Windows uplink choice to newly created sockets
through a shared interface index, so they use the current adapter after a change.
VNT exposes the single-endpoint TCP punch method so vnt-core can schedule
and cancel individual attempts alongside its rate-limited UDP probes.
