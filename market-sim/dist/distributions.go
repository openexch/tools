// Package dist holds the research-based order-flow distributions (they
// follow Gopikrishnan et al. 2000, Bouchaud et al. 2002,
// Maslov & Mills 2001, Avellaneda-Stoikov).
package dist

import (
	"math"
	"math/rand"
)

// ParetoQuantity generates a power-law distributed quantity.
// This matches empirical observations that most orders are small,
// with occasional large "whale" orders.
// alpha=1.5 gives realistic heavy tail (Gopikrishnan et al. 2000)
func ParetoQuantity(minQty, alpha float64) float64 {
	u := rand.Float64()
	if u < 0.001 {
		u = 0.001 // Avoid division by zero
	}
	return minQty / math.Pow(u, 1/alpha)
}

// ExponentialLevel generates price level distance from mid-price.
// Most orders cluster near the spread (Bouchaud et al. 2002).
// lambda=0.3 concentrates ~70% of orders within first 5 levels.
func ExponentialLevel(lambda float64) int {
	u := rand.Float64()
	if u < 0.001 {
		u = 0.001
	}
	level := int(-math.Log(u)/lambda) + 1
	return level
}

// BurstProbability returns probability of generating extra orders
// based on recent activity level (simplified Hawkes).
func BurstProbability(baseProb float64, recentTradeRate float64, sensitivity float64) float64 {
	prob := baseProb + sensitivity*recentTradeRate
	if prob > 1.0 {
		prob = 1.0
	}
	return prob
}

// ImbalanceSkew returns bid probability adjustment based on book imbalance.
// Implements Avellaneda-Stoikov style quote skewing.
// imbalance: -1 (all asks) to +1 (all bids)
// strength: how aggressively to counter imbalance (0.1-0.3 typical)
func ImbalanceSkew(imbalance, strength float64) float64 {
	// If bids dominate (positive imbalance), favor generating asks
	// Returns adjustment to bid probability (-0.3 to +0.3 typically)
	return -imbalance * strength
}

// ClampQuantity ensures quantity stays within reasonable bounds.
func ClampQuantity(qty, minQty, maxQty float64) float64 {
	if qty < minQty {
		return minQty
	}
	if qty > maxQty {
		return maxQty
	}
	return qty
}
