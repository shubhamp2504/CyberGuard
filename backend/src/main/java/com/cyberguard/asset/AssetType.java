package com.cyberguard.asset;

public enum AssetType {
    WEBSITE,
    API,
    REPOSITORY,
    MODULE,
    CONTAINER_IMAGE,
    CONFIG_BUNDLE;

    public boolean isNetworkTarget() {
        return this == WEBSITE || this == API;
    }
}
