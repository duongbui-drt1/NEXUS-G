using NexusGuard.Protocol;
using Xunit;

namespace NexusGuard.Tests;

public class ProtocolConstantsTests
{
    [Fact]
    public void ProtocolVersionMatchesSpec()
    {
        Assert.Equal(1, ProtocolConstants.ProtocolVersion);
        Assert.Equal("NexusGuard.Ipc.v1", ProtocolConstants.DefaultPipeName);
        Assert.Equal(1_048_576, ProtocolConstants.MaxFrameBytes);
    }
}
