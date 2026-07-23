from matplotlib.colors import to_rgba
import pandas as pd
import matplotlib.pyplot as plt
import numpy as np

# Read data
file = "results/HigherNonFHSparse.txt"
df_nonfh = pd.read_csv(file, skipinitialspace=True)

# Replace zero values with NaN
df_nonfh = df_nonfh.replace(0, np.nan)
df_nonfh.columns = df_nonfh.columns.str.strip()

# ============================================================
# Configuration: (numClient, vecLen) combinations
# ============================================================
configs = [
    (20, 1),
    (40, 1)
   ]

# Color map for each configuration
colors = {
    (20, 1): "#2121D7",
    (40, 1): "#57D3B0",
}

# ============================================================
# CoeffNZ values and linestyles
# ============================================================
coeff_nz_values = [20,  80]
linestyles = {
    20: "--",      
    80: "-",    
}

# ============================================================
# Metrics to plot
# ============================================================
metrics = {
    "Setup": "Setup",
    "Encryption": "Encryption",
    "KeyGeneration": "KeyGeneration",
    "Decryption": "Decryption"
}

# ============================================================
# Plot settings
# ============================================================
plt.rcParams.update({
    "font.size": 13,
    "axes.labelsize": 13,
    "legend.fontsize": 13,
    "font.family": "serif",
    "mathtext.fontset": "cm",
})

# ============================================================
# Create figures (one per metric, like original)
# ============================================================

for metric, title in metrics.items():

    fig, ax = plt.subplots(figsize=(7, 6))
    
    # Select unit
    if metric in ["Setup", "Encryption"]:
        divisor = 1e6
        unit = "milliseconds"
    else:
        divisor = 1e9
        unit = "seconds"

    # Plot for each configuration and coeffNZ value
    for nc, vl in configs:
        for coeff_nz in coeff_nz_values:
            
            # Filter data
            raw = df_nonfh[
                (df_nonfh["#numClient"] == nc) &
                (df_nonfh["#vecLen"] == vl) &
                (df_nonfh["#coeffNZ"] == coeff_nz)
            ]
            
            if len(raw) == 0:
                continue
            
            # Calculate statistics grouped by degree
            subset = (
                raw
                .groupby("#degree")[metric]
                .agg(["mean", "std"])
                .reset_index()
                .sort_values("#degree")
            )
            
            # Create label
            label = f"n = {nc}, {coeff_nz}%"

            
            # Plot with specific color and linestyle
            ax.errorbar(
                subset["#degree"],
                subset["mean"] / divisor,
                yerr=subset["std"] / divisor,
                marker="o",
                linewidth=2,
                markersize=4,
                capsize=4,
                color=colors[(nc, vl)],
                linestyle=linestyles[coeff_nz],
                label=label,
                # alpha=0.85,
                ecolor=to_rgba(colors[(nc, vl)], 0.5),
                elinewidth=1, 
            )
    
    # Labels and formatting
    ax.set_title(f"{title}")
    ax.set_xlabel("degree")
    ax.set_ylabel(f"{unit}")
    ax.tick_params(axis='y', right=True, labelright=False)
    ax.tick_params(which='major', direction='in', right=True)
    ax.tick_params(which='minor', direction='in')
    ax.set_xticks(sorted(df_nonfh["#degree"].unique()))
    
    # Use Logarithmic scale for KeyGeneration and Decryption
    if metric in ["KeyGeneration", "Decryption"]:
        ax.set_yscale("log")
    
   
    ax.legend(loc="lower right")

    # Save
    fig.tight_layout()
    filename = metric.replace(" ", "_")
    
    fig.savefig(
        f"results/{filename}-Sparse.pdf",
        bbox_inches="tight"
    )
   


# Show all figures
# plt.show()
