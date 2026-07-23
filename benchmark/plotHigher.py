# # ----------------------------------------------------
from matplotlib.colors import to_rgba
import pandas as pd
import matplotlib.pyplot as plt

# ----------------------------------------------------
# Read data
# ----------------------------------------------------

nonFHfile = "results/HigherNonFHFull.txt"
FHfile = "results/HigherFHFull.txt"

df_fh = pd.read_csv(FHfile, skipinitialspace=True)
df_nonfh = pd.read_csv(nonFHfile, skipinitialspace=True)

df_fh.columns = df_fh.columns.str.strip()
df_nonfh.columns = df_nonfh.columns.str.strip()


# ----------------------------------------------------
# Configurations to compare
# ----------------------------------------------------

configs = [
     (20, 1),
    (40, 1),
]

# Color map for each configuration
colors = {
    (20,1): "#2121D7",
    (40,1): "#57D3B0",
}
    

# ----------------------------------------------------
# Metrics to plot
# ----------------------------------------------------

metrics = {
    "Setup": "Setup",
    "Encryption": "Encryption",
    "KeyGeneration": "KeyGeneration",
    "Decryption": "Decryption"
}


# ----------------------------------------------------
# Plot settings
# ----------------------------------------------------


plt.rcParams.update({
    "font.size": 13,
    "axes.labelsize": 13,
    "legend.fontsize": 13,
    "font.family": "serif",
    "mathtext.fontset": "cm",
})


# ----------------------------------------------------
# Create figures
# ----------------------------------------------------

for metric, title in metrics.items():

    fig, ax = plt.subplots(figsize=(7,6))
    
    # Select unit
    if metric in ["Setup", "Encryption"]:
        divisor = 1e6
        unit = "milliseconds"
    else:
        divisor = 1e9
        unit = "seconds"

    # Plot FH data
    for nc, vl in configs:
        raw = df_fh[
            (df_fh["#numClient"] == nc) &
            (df_fh["#vecLen"] == vl)
        ]

        #show single data points
        # ax.scatter(
        #     raw["#degree"],
        #     raw[metric] / divisor,
        #     alpha=0.35,
        #     s=15,
        #     marker="o",
        #     color=colors[(nc, vl)]
        # )

        # Select configuration and calculate statistics
        subset = (
            raw
            .groupby("#degree")[metric]
            .agg(["mean", "std"])
            .reset_index()
            .sort_values("#degree")
        )

        # Plot average (if you want standard deviation, uncomment the yerr line)
        ax.errorbar(
            subset["#degree"],
            subset["mean"] / divisor,
            yerr=subset["std"] / divisor,
            marker="o",
            linewidth=2,
            markersize=4,
            capsize=4,
            color=colors[(nc, vl)],
            label=f"n = {nc}",
            linestyle="-",
            ecolor=to_rgba(colors[(nc, vl)], 0.5),
            elinewidth=1, 
        )

      

    # Plot NonFH data
    for nc, vl in configs:
        raw = df_nonfh[
            (df_nonfh["#numClient"] == nc) &
            (df_nonfh["#vecLen"] == vl)
        ]

        #show single data points
        # ax.scatter(
        #     raw["#degree"],
        #     raw[metric] / divisor,
        #     alpha=0.35,
        #     s=15,
        #     marker="s",
        #     color=colors[(nc, vl)]
        # )

        # Select configuration and calculate statistics
        subset = (
            raw
            .groupby("#degree")[metric]
            .agg(["mean", "std"])
            .reset_index()
            .sort_values("#degree")
        )

        # Plot average (if you want standard deviation, uncomment the yerr line)
        eb = ax.errorbar(
            subset["#degree"],
            subset["mean"] / divisor,
            yerr=subset["std"] / divisor,
            marker="o",
            linewidth=2,
            markersize=4,
            capsize=4,
            color=colors[(nc, vl)],
           # label=f"n = {nc}",
            linestyle="--",
            ecolor=to_rgba(colors[(nc, vl)], 0.5),
            elinewidth=1, 
        )

            

    # Labels
    ax.set_title(f"{title}")
    ax.set_xlabel("degree")
    ax.set_ylabel(f"{unit}")
    ax.tick_params(axis='y', right=True, labelright=False)
    ax.tick_params(which='major', direction='in', right=True)
    ax.tick_params(which='minor', direction='in', right=True)
    ax.set_xticks(sorted(df_fh["#degree"].unique()))
    
    # Use Logarithmic scale for KeyGeneration and Decryption
    if metric in ["KeyGeneration", "Decryption"]:
        ax.set_yscale("log")
    
    # ax.grid(True)
    ax.legend( loc="lower right")

    # Save
    fig.tight_layout()

    filename = metric.replace(" ", "_")


    fig.savefig(
        f"results/{filename}-Full.pdf",
        bbox_inches="tight"
    )

# Show all figures
# plt.show()
